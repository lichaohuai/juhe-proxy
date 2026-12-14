package main

// App 层接线测试：用真实的 proxy.Session + httptest 假发码后端，验证
//   - 发码请求带上新字段(installId / client / clientVersion / os / arch)；
//   - 每次状态变化都会推送，推送/轮询拿到的 running 恒等于 state=="online"；
//   - 未配置、授权无效时的表现；关闭确认策略；诊断信息打码。

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"juheproxy/internal/proxy"
)

const testInstallID = "0123456789abcdef0123456789abcdef"

type recorder struct {
	mu   sync.Mutex
	sts  []Status
	clip []string
}

func (r *recorder) emit(st Status) {
	r.mu.Lock()
	r.sts = append(r.sts, st)
	r.mu.Unlock()
}

func (r *recorder) all() []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Status(nil), r.sts...)
}

func newTestApp(t *testing.T, apiURL string) (*App, *recorder) {
	t.Helper()
	t.Setenv("JUHE_STATE_DIR", t.TempDir())
	rec := &recorder{}
	a := NewApp(proxy.Config{APIURL: apiURL}, proxy.InstallIdentity{ID: testInstallID, Persisted: true}, []string{"测试说明"})
	a.emit = rec.emit
	// 不碰真实用户目录；返回一个假路径，验证只记文件名。
	a.cleanup = func() []string { return []string{"/Users/someone/AppData/wxbot-proxy/bin/wxbot-frpc.exe"} }
	a.clipboard = func(s string) error {
		rec.mu.Lock()
		rec.clip = append(rec.clip, s)
		rec.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { a.shutdown(context.Background()) })
	return a, rec
}

func waitUntil(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func checkInvariant(t *testing.T, st Status) {
	t.Helper()
	if st.Running != (st.State == "online") {
		t.Fatalf("running=%v but state=%q", st.Running, st.State)
	}
	if st.Version != version || st.ClientIDShort != testInstallID[:8] {
		t.Fatalf("version/clientIdShort not filled: %+v", st)
	}
}

func TestAppLicenseErrorWiring(t *testing.T) {
	var mu sync.Mutex
	var got proxy.ProvisionRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		_ = json.NewDecoder(r.Body).Decode(&got)
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"error":"授权码无效"}`))
	}))
	defer srv.Close()

	a, rec := newTestApp(t, srv.URL)
	a.startup(context.Background()) // 已配置 → 自动启动

	waitUntil(t, 5*time.Second, "error state pushed", func() bool {
		sts := rec.all()
		return len(sts) > 0 && sts[len(sts)-1].State == "error"
	})
	for _, st := range rec.all() {
		checkInvariant(t, st)
	}
	st := a.GetStatus()
	checkInvariant(t, st)
	if st.ErrKind != "license" || st.Title != "授权无效" || !strings.Contains(st.Hint, "授权码无效") || !st.Configured {
		t.Fatalf("unexpected status: %+v", st)
	}
	if needsCloseConfirm(proxy.State(st.State)) {
		t.Fatal("error state must not ask for close confirmation")
	}

	mu.Lock()
	defer mu.Unlock()
	if got.InstallID != testInstallID || len(got.Client) != 12 || got.ClientVersion != version ||
		got.OS != runtime.GOOS || got.Arch != runtime.GOARCH || got.Rotate {
		t.Fatalf("provision request fields: %+v", got)
	}
}

func TestAppNotConfigured(t *testing.T) {
	a, rec := newTestApp(t, "")
	a.startup(context.Background())
	waitUntil(t, 2*time.Second, "initial push", func() bool { return len(rec.all()) > 0 })

	st := a.GetStatus()
	checkInvariant(t, st)
	if st.Configured || st.Reason == "" || st.State != "error" || st.ErrKind != "config" || st.Title != "未配置" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if r := a.StartProxy(); r.OK || r.Error == "" {
		t.Fatalf("StartProxy without apiURL must fail: %+v", r)
	}
	if a.CopyCode() {
		t.Fatal("CopyCode without code must return false")
	}
}

// 发码成功但 frps 连不上：守护应在后台重试(connecting/reconnecting)，代码已下发且保持；
// StartProxy 非阻塞；CopyCode 复制的是这份代码；诊断信息里不能出现任何口令 / 代码 / 完整 ID。
func TestAppProvisionedButServerDownAndDiagnosticsRedacted(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := dead.Addr().(*net.TCPAddr).Port
	dead.Close() // 端口关掉：frp 登录必然失败

	const (
		token     = "tok-SECRET-9f8e7d6c5b4a"
		pass      = "pass-SECRET-1a2b3c4d"
		leaseTok  = "lease0123456789abcdef0123456789ab"
		codeValue = "WXP1:CODE-SECRET-abcdefghijklmnopqrstuvwxyz0123456789"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "code": codeValue,
			"frpc": map[string]any{
				"serverAddr": "127.0.0.1", "serverPort": deadPort, "token": token,
				"remotePort": 16123, "socks5User": "u-test", "socks5Pass": pass, "leaseToken": leaseTok,
			},
			"lease": map[string]any{"sticky": true, "new": false, "portBusy": false},
		})
	}))
	defer srv.Close()

	a, rec := newTestApp(t, srv.URL)
	a.startup(context.Background())

	waitUntil(t, 5*time.Second, "code delivered", func() bool { return a.GetStatus().Code == codeValue })
	st := a.GetStatus()
	checkInvariant(t, st)
	if st.Running || !st.Sticky {
		t.Fatalf("must not be online against a dead frps: %+v", st)
	}
	if !needsCloseConfirm(proxy.State(st.State)) {
		t.Fatalf("active state %q should ask for close confirmation", st.State)
	}

	begin := time.Now()
	if r := a.StartProxy(); !r.OK || r.Code != codeValue {
		t.Fatalf("StartProxy: %+v", r)
	}
	if d := time.Since(begin); d > 500*time.Millisecond {
		t.Fatalf("StartProxy blocked for %v", d)
	}

	if !a.CopyCode() {
		t.Fatal("CopyCode failed")
	}
	rec.mu.Lock()
	clip := append([]string(nil), rec.clip...)
	rec.mu.Unlock()
	if len(clip) != 1 || clip[0] != codeValue {
		t.Fatalf("clipboard got %d writes", len(clip))
	}

	// 让 frp 记几行"连不上"的日志再取诊断信息。
	time.Sleep(1500 * time.Millisecond)
	diag := a.GetDiagnostics()
	for _, secret := range []string{token, pass, leaseTok, codeValue, testInstallID} {
		if strings.Contains(diag, secret) {
			t.Fatalf("diagnostics leaks a secret (len %d)", len(secret))
		}
	}
	if strings.Contains(diag, "/Users/someone") {
		t.Fatal("diagnostics should only list file names of cleaned-up files")
	}
	for _, want := range []string{"版本: " + version, "本机 ID: " + testInstallID[:8], "测试说明", "已清理旧版遗留文件: wxbot-frpc.exe", "--- 状态变化", "--- 日志"} {
		if !strings.Contains(diag, want) {
			t.Fatalf("diagnostics missing %q:\n%s", want, diag)
		}
	}

	for _, s := range rec.all() {
		checkInvariant(t, s)
	}

	stopped := a.StopProxy()
	checkInvariant(t, stopped)
	if stopped.State != "idle" || stopped.Code != codeValue {
		t.Fatalf("after stop: state=%q codeKept=%v", stopped.State, stopped.Code == codeValue)
	}
}

func TestCloseConfirmPolicy(t *testing.T) {
	for st, want := range map[proxy.State]bool{
		proxy.StateIdle: false, proxy.StateError: false,
		proxy.StateProvisioning: true, proxy.StateConnecting: true,
		proxy.StateOnline: true, proxy.StateReconnecting: true,
	} {
		if got := needsCloseConfirm(st); got != want {
			t.Errorf("needsCloseConfirm(%s)=%v want %v", st, got, want)
		}
	}

	win := closeDialogOptions("windows")
	if win.Title != closeTitle || win.Message != closeMessage || len(win.Buttons) != 0 || win.DefaultButton != "No" {
		t.Fatalf("windows options: %+v", win)
	}
	mac := closeDialogOptions("darwin")
	if len(mac.Buttons) != 2 || mac.DefaultButton != closeKeepBtn || mac.CancelButton != closeKeepBtn {
		t.Fatalf("darwin options: %+v", mac)
	}
	// W2: 只有明确选了「不退出」才拦下; 弹框失败 (Windows 上 Wails 返回 "" 且 err=nil) 必须照常退出, 窗口不能关不掉
	for res, want := range map[string]bool{"Yes": false, closeQuitBtn: false, "No": true, closeKeepBtn: true, "": false, "Error": false} {
		if keepOpen(res) != want {
			t.Errorf("keepOpen(%q) != %v", res, want)
		}
	}
}

// 推送是合并的：连续多次信号只会推最新状态，而且 shutdown 之后不再推。
func TestEmitLoopCoalescesAndStopsOnShutdown(t *testing.T) {
	a, rec := newTestApp(t, "")
	a.startup(context.Background())
	for i := 0; i < 50; i++ {
		a.signal()
	}
	waitUntil(t, 2*time.Second, "at least one push", func() bool { return len(rec.all()) > 0 })
	a.shutdown(context.Background())
	n := len(rec.all())
	a.signal()
	time.Sleep(100 * time.Millisecond)
	if len(rec.all()) != n {
		t.Fatal("pushed after shutdown")
	}
	if n > 50 {
		t.Fatalf("expected coalesced pushes, got %d", n)
	}
}
