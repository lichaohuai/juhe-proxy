package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"juheproxy/internal/proxy"
)

// 更新通知的 App 接线: 后台检查 → 状态里带 update → 「下载新版」交给系统浏览器 / 「稍后」本次运行不再提示。

type fakeUpdates struct {
	mu    sync.Mutex
	calls int
	seq   []func() (proxy.UpdateInfo, bool, error) // 第 i 次检查的结果; 用完后重复最后一个
}

func (f *fakeUpdates) check(context.Context) (proxy.UpdateInfo, bool, error) {
	f.mu.Lock()
	i := f.calls
	f.calls++
	if i >= len(f.seq) {
		i = len(f.seq) - 1
	}
	fn := f.seq[i]
	f.mu.Unlock()
	return fn() // 不持锁调用: 结果函数可以阻塞 (测试用它卡住某一次检查)
}

func (f *fakeUpdates) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newUpdateApp(t *testing.T, f *fakeUpdates) (*App, *[]string) {
	t.Helper()
	a, _ := newTestApp(t, "") // 没配发码地址: 隧道不启动, 只测更新
	a.cfg.UpdateURL = "https://wxproxy.example.com/client/latest.json"
	a.checkUpdate = f.check
	a.updateFirst, a.updateEvery, a.updateRetry = 10*time.Millisecond, time.Hour, 30*time.Millisecond
	var mu sync.Mutex
	opened := []string{}
	a.openURL = func(u string) { mu.Lock(); opened = append(opened, u); mu.Unlock() }
	return a, &opened
}

var newer = func() (proxy.UpdateInfo, bool, error) {
	return proxy.UpdateInfo{Latest: "2.0.1", Notes: "修复", URL: "https://wxproxy.example.com/client/2.0.1/x.exe", Site: "wxproxy.example.com"}, true, nil
}

func TestAppUpdateBannerOpenAndDismiss(t *testing.T) {
	f := &fakeUpdates{seq: []func() (proxy.UpdateInfo, bool, error){newer}}
	a, opened := newUpdateApp(t, f)
	if a.GetStatus().Update != nil || a.OpenUpdate() {
		t.Fatal("before the first check there is nothing to show/open")
	}
	a.startup(context.Background())
	waitUntil(t, 3*time.Second, "update banner", func() bool { return a.GetStatus().Update != nil })
	u := a.GetStatus().Update
	if u.Latest != "2.0.1" || u.Notes != "修复" || u.Required || u.Site != "wxproxy.example.com" {
		t.Fatalf("banner: %+v", u)
	}
	raw, _ := json.Marshal(a.GetStatus())
	if strings.Contains(string(raw), "x.exe") {
		t.Fatal("download URL must not be sent to the frontend (opened by the backend after validation)")
	}
	if !a.OpenUpdate() || len(*opened) != 1 || (*opened)[0] != "https://wxproxy.example.com/client/2.0.1/x.exe" {
		t.Fatalf("open: %v", *opened)
	}
	if st := a.DismissUpdate(); st.Update != nil {
		t.Fatal("「稍后」之后本次运行不再提示这个版本")
	}
	if !strings.Contains(a.GetDiagnostics(), "更新: 有新版 2.0.1") {
		t.Fatal("diagnostics should mention the update")
	}
	// 更新的版本出来 → 再提示
	a.mu.Lock()
	a.update = &proxy.UpdateInfo{Latest: "2.0.2", URL: "https://wxproxy.example.com/c/2.0.2.exe"}
	a.mu.Unlock()
	if st := a.GetStatus(); st.Update == nil || st.Update.Latest != "2.0.2" {
		t.Fatal("a newer version than the dismissed one must be shown again")
	}
}

func TestAppRequiredUpdateCannotBeDismissed(t *testing.T) {
	f := &fakeUpdates{seq: []func() (proxy.UpdateInfo, bool, error){func() (proxy.UpdateInfo, bool, error) {
		return proxy.UpdateInfo{Latest: "2.1.0", URL: "https://wxproxy.example.com/x.exe", Required: true}, true, nil
	}}}
	a, _ := newUpdateApp(t, f)
	a.startup(context.Background())
	waitUntil(t, 3*time.Second, "required banner", func() bool { return a.GetStatus().Update != nil })
	if st := a.DismissUpdate(); st.Update == nil || !st.Update.Required {
		t.Fatal("required update must stay visible")
	}
}

// 检查失败: 按 updateRetry 重试; 已有的「有新版」结论不因一次失败消失; 查到已是最新才清掉。
func TestAppUpdateRetryAndKeepOnFailure(t *testing.T) {
	fail := func() (proxy.UpdateInfo, bool, error) { return proxy.UpdateInfo{}, false, context.DeadlineExceeded }
	release := make(chan struct{})
	latestAfterRelease := func() (proxy.UpdateInfo, bool, error) { <-release; return proxy.UpdateInfo{}, false, nil }
	f := &fakeUpdates{seq: []func() (proxy.UpdateInfo, bool, error){fail, newer, fail, latestAfterRelease}}
	a, _ := newUpdateApp(t, f)
	a.updateEvery = 30 * time.Millisecond // 让成功后的下一次也很快到
	a.startup(context.Background())
	waitUntil(t, 3*time.Second, "retry after failure then banner", func() bool { return a.GetStatus().Update != nil })
	waitUntil(t, 3*time.Second, "4th check started (3rd failed)", func() bool { return f.count() >= 4 })
	if a.GetStatus().Update == nil {
		t.Fatal("a failed check must not hide an update found earlier")
	}
	if !strings.Contains(a.GetDiagnostics(), "更新: 有新版 2.0.1") {
		t.Fatal("diagnostics keep the known update while the last check failed")
	}
	close(release)
	waitUntil(t, 3*time.Second, "up-to-date result clears the banner", func() bool { return a.GetStatus().Update == nil })
}

func TestAppUpdateLoopStopsOnShutdown(t *testing.T) {
	f := &fakeUpdates{seq: []func() (proxy.UpdateInfo, bool, error){newer}}
	a, _ := newUpdateApp(t, f)
	a.updateEvery = 20 * time.Millisecond
	a.startup(context.Background())
	waitUntil(t, 3*time.Second, "a few checks", func() bool { return f.count() >= 2 })
	a.shutdown(context.Background())
	n := f.count()
	time.Sleep(150 * time.Millisecond)
	if f.count() > n+1 {
		t.Fatalf("update loop kept running after shutdown: %d → %d", n, f.count())
	}
}

func TestAppNoUpdateURLNoChecks(t *testing.T) {
	f := &fakeUpdates{seq: []func() (proxy.UpdateInfo, bool, error){newer}}
	a, _ := newUpdateApp(t, f)
	a.cfg.UpdateURL = ""
	a.startup(context.Background())
	time.Sleep(100 * time.Millisecond)
	if f.count() != 0 || !strings.Contains(a.GetDiagnostics(), "更新: 未配置更新地址") {
		t.Fatalf("no update URL → no checks (got %d)", f.count())
	}
}

// 接线: 默认 checkUpdate 用的是 cfg.UpdateURL + 编译期版本号 + 本机平台, 经真实 HTTP 拉清单。
func TestAppUpdateDefaultWiringHitsManifest(t *testing.T) {
	old := version
	version = "2.0.0"
	t.Cleanup(func() { version = old })
	var hits atomic.Int32
	var ua atomic.Value
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		ua.Store(r.Header.Get("User-Agent"))
		b, _ := json.Marshal(proxy.ReleaseManifest{Version: "2.0.3", Page: srv.URL + "/"})
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	a, _ := newTestApp(t, "")
	a.cfg.UpdateURL = srv.URL + "/client/latest.json"
	a.updateFirst = 10 * time.Millisecond
	a.openURL = func(string) {}
	a.startup(context.Background())
	waitUntil(t, 3*time.Second, "banner via real manifest", func() bool {
		st := a.GetStatus()
		return st.Update != nil && st.Update.Latest == "2.0.3"
	})
	if hits.Load() < 1 || !strings.HasPrefix(ua.Load().(string), "wxbot-proxy/2.0.0 (") {
		t.Fatalf("hits=%d ua=%v", hits.Load(), ua.Load())
	}
}
