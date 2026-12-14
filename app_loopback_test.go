//go:build loopback

package main

// App 层回环测试：真实 frps 子进程(JUHE_FRPS_BIN) + 假发码后端 + 真实的进程内 frp 客户端，
// 从 App 的入口(startup 自动启动)一路走到 online，验证推送给前端的状态、复制代码和退出确认。
//
//	JUHE_FRPS_BIN=/abs/path/frps-0.53.2 go test -race -tags loopback -run Loopback .

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"juheproxy/internal/proxy"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startTestFrps(t *testing.T, token string) int {
	t.Helper()
	bin := os.Getenv("JUHE_FRPS_BIN")
	if bin == "" {
		t.Skip("set JUHE_FRPS_BIN to a local frps 0.53.2 binary")
	}
	port := freeTCPPort(t)
	cfg := fmt.Sprintf("bindAddr = \"127.0.0.1\"\nbindPort = %d\nproxyBindAddr = \"127.0.0.1\"\n"+
		"auth.method = \"token\"\nauth.token = \"%s\"\nlog.to = \"console\"\nlog.level = \"warn\"\n", port, token)
	path := filepath.Join(t.TempDir(), "frps.toml")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", path)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	waitUntil(t, 5*time.Second, "frps listening", func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return port
}

func TestLoopbackAppReachesOnline(t *testing.T) {
	const token = "app-loopback-token-7c1d"
	frpsPort := startTestFrps(t, token)
	remotePort := freeTCPPort(t)
	const code = "WXP1:app-loopback-code-0123456789abcdef"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "code": code,
			"frpc": map[string]any{
				"serverAddr": "127.0.0.1", "serverPort": frpsPort, "token": token,
				"remotePort": remotePort, "socks5User": "u-loop", "socks5Pass": "p-loop-secret",
			},
			"lease": map[string]any{"sticky": true},
		})
	}))
	defer srv.Close()

	a, rec := newTestApp(t, srv.URL)
	a.startup(context.Background())

	waitUntil(t, 15*time.Second, "online pushed", func() bool {
		sts := rec.all()
		return len(sts) > 0 && sts[len(sts)-1].State == "online"
	})
	seen := map[string]bool{}
	for _, st := range rec.all() {
		checkInvariant(t, st)
		seen[st.State] = true
	}
	if !seen["provisioning"] && !seen["connecting"] {
		t.Fatalf("expected intermediate states to be pushed, saw %v", seen)
	}
	st := a.GetStatus()
	if !st.Running || st.Code != code || !st.Sticky || st.LastOnlineAt == 0 || st.Title != "已连接 · 出口为本机网络" {
		t.Fatalf("online status: %+v", st)
	}
	if !needsCloseConfirm(proxy.State(st.State)) {
		t.Fatal("online must ask for close confirmation")
	}
	if !a.CopyCode() {
		t.Fatal("CopyCode failed")
	}

	a.shutdown(context.Background())
	if a.session.Snapshot().State != proxy.StateIdle {
		t.Fatal("shutdown must stop the session")
	}
	waitUntil(t, 3*time.Second, "remote port released", func() bool {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort), 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err != nil
	})
}
