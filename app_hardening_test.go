package main

// 审查发现的回归锁 (App 接线层): SEC-1 (客户端) / W6。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"juheproxy/internal/proxy"
)

// 本机 ID 没能保存 (每次启动都是新的随机 ID) 时也要带上这个临时 ID 发码: 2.x 的发码服务 (stickyOnly, 124)
// 不接受不带 installId 的老式发码, 不带就永远 400 (审查 2026-09-28 blocker)。
// 取舍 (原 SEC-1 顾虑): 这种机器每次启动各占一条租约; 靠每 IP 新租约限流 + 池满时淘汰闲置租约回收, 且这种机器极少。
// 界面上照旧提示「重开软件后端口可能变化」(ident.Warning → notes)。
func TestAppSendsInstallIDEvenWhenUnpersisted(t *testing.T) {
	var mu sync.Mutex
	var reqs []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		reqs = append(reqs, m)
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"ok":false,"error":"stop here"}`))
	}))
	defer srv.Close()
	for _, persisted := range []bool{true, false} {
		t.Setenv("JUHE_STATE_DIR", t.TempDir())
		a := NewApp(proxy.Config{APIURL: srv.URL}, proxy.InstallIdentity{ID: testInstallID, Persisted: persisted,
			Warning: map[bool]string{true: "", false: "无法保存客户端 ID"}[persisted]}, nil)
		a.emit = func(Status) {}
		a.cleanup = func() []string { return nil }
		a.startup(context.Background())
		waitUntil(t, 5*time.Second, "provision request", func() bool { mu.Lock(); defer mu.Unlock(); return len(reqs) > 0 })
		a.shutdown(context.Background())
		mu.Lock()
		got, _ := reqs[len(reqs)-1]["installId"].(string)
		reqs = nil
		mu.Unlock()
		if persisted && got != testInstallID {
			t.Fatalf("persisted ID must be sent, got %q", got)
		}
		if !persisted && !strings.Contains(strings.Join(a.notes, "\n"), "无法保存客户端 ID") {
			t.Fatal("unpersisted ID must keep the user-visible warning")
		}
		if !persisted && got != testInstallID {
			t.Fatalf("unpersisted (temporary) installId must still be sent to a stickyOnly server, got %q", got)
		}
	}
}

// W6: 诊断信息里不能出现用户目录的完整路径 (Windows 上含用户名)。
func TestDiagnosticsRedactHomeDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || len(home) < 4 {
		t.Skip("no home dir")
	}
	lockPath := filepath.Join(home, "AppData", "Local", "wxbot-proxy", "instance.lock")
	_, lockErr := os.OpenFile(filepath.Join(t.TempDir(), "missing", "instance.lock"), os.O_RDWR, 0)
	a, _ := newTestApp(t, "")
	a.addNote("单实例锁不可用: " + proxy.DescribeFSError(lockErr))
	a.addNote("some other component logged " + lockPath)
	diag := a.GetDiagnostics()
	if strings.Contains(diag, home) || strings.Contains(diag, filepath.ToSlash(home)) {
		t.Fatalf("diagnostics leak the home directory:\n%s", diag)
	}
	if !strings.Contains(diag, "单实例锁不可用: open instance.lock:") {
		t.Fatalf("lock note should keep op + file name:\n%s", diag)
	}
}
