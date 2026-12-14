package main

// 审查发现的回归锁 (provisiond 接线层): COMPAT-1 / SEC-1 / F2 / SEC-5 / SEC-7 / F3。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func legacyBody() map[string]any { return map[string]any{"license": "", "client": "425fd6813423"} }

// COMPAT-1 / SEC-1 / F2: 编 installId 把池子刷满之后, 老客户端 (无 installId) 仍然 200 (以前 503, 老 app 不重试)。
func TestLeaseFloodDoesNotStarveLegacyClients(t *testing.T) {
	h := newHarness(t) // 池 16000-16049 保留 16037 → 49 个可分配, 自动给老客户端留 4 个
	created := 0
	for i := 0; i < 60; i++ {
		st, r := h.provision(req(newInstallID(t)))
		if st == 200 && r.OK {
			created++
			continue
		}
		if st != 503 {
			t.Fatalf("flood: HTTP %d", st)
		}
	}
	if created != 45 {
		t.Fatalf("new leases must stop at pool-reserve = 45, got %d", created)
	}
	ports := map[int]bool{}
	for i := 0; i < 4; i++ {
		st, r := h.provision(legacyBody())
		h.checkOK(st, r)
		if _, leased := h.s.leases.TokenForPort(r.Frpc.RemotePort); leased || ports[r.Frpc.RemotePort] {
			t.Fatalf("legacy got leased/duplicate port %d", r.Frpc.RemotePort)
		}
		ports[r.Frpc.RemotePort] = true
	}
	h.start() // 重启后照样
	st, r := h.provision(legacyBody())
	h.checkOK(st, r)
	// 刷池子的租约从没上过线: 1h 后新客户可以挤掉它们, 老客户端的预留不受影响
	h.advance(2 * time.Hour)
	st, r = h.provision(req(newInstallID(t)))
	h.checkOK(st, r)
	st, r = h.provision(legacyBody())
	h.checkOK(st, r)
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

// provisionFrom 模拟经本机 nginx 反代 (X-Real-IP) 来的请求。
func (h *harness) provisionFrom(ip string, body any) int {
	h.t.Helper()
	b, _ := json.Marshal(body)
	rq, _ := http.NewRequest("POST", h.api.URL+"/api/provision", bytes.NewReader(b))
	rq.Header.Set("Content-Type", "application/json")
	rq.Header.Set("X-Real-IP", ip)
	resp, err := http.DefaultClient.Do(rq)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode == 429 && resp.Header.Get("Retry-After") == "" {
		h.t.Fatal("429 without Retry-After")
	}
	return resp.StatusCode
}

// COMPAT-1 / SEC-1 / SEC-5: 按来源 IP 限流; 新建租约另有 每 IP / 全局 两道。命中老租约、老客户端不算新建。
func TestProvisionRateLimits(t *testing.T) {
	h := newHarness(t)
	h.cfg.RateLimit = &RateLimitConfig{PerIPPerMinute: 6, NewLeasesPerIPPerHour: 2, NewLeasesPerHour: 3}
	h.start()
	a1, a2 := newInstallID(t), newInstallID(t)
	for _, id := range []string{a1, a2} {
		if st := h.provisionFrom("198.51.100.1", req(id)); st != 200 {
			t.Fatalf("A new lease: %d", st)
		}
	}
	if st := h.provisionFrom("198.51.100.1", req(newInstallID(t))); st != 429 {
		t.Fatalf("A third new lease within the hour must be 429, got %d", st)
	}
	if st := h.provisionFrom("198.51.100.1", req(a1)); st != 200 {
		t.Fatalf("re-provisioning an existing lease is not a new lease: %d", st)
	}
	if st := h.provisionFrom("198.51.100.1", legacyBody()); st != 200 {
		t.Fatalf("legacy from A: %d", st)
	}
	if st := h.provisionFrom("198.51.100.2", req(newInstallID(t))); st != 200 { // 全局第 3 条
		t.Fatalf("B new lease: %d", st)
	}
	if st := h.provisionFrom("198.51.100.3", req(newInstallID(t))); st != 429 {
		t.Fatalf("global new-lease cap must apply across IPs, got %d", st)
	}
	if st := h.provisionFrom("198.51.100.3", legacyBody()); st != 200 { // 全局满了也不影响老客户端
		t.Fatalf("legacy while the global new-lease cap is reached: %d", st)
	}
	for i := 0; i < 6; i++ { // C 已用 2 次, 再 4 次到上限
		st := h.provisionFrom("198.51.100.3", legacyBody())
		if i < 4 && st != 200 || i >= 4 && st != 429 {
			t.Fatalf("per-IP request limit: request %d → %d", i, st)
		}
	}
	if st := h.provisionFrom("198.51.100.4", legacyBody()); st != 200 { // 别的 IP 不受影响
		t.Fatalf("other IP: %d", st)
	}
	h.advance(time.Hour)
	if st := h.provisionFrom("198.51.100.1", req(newInstallID(t))); st != 200 {
		t.Fatalf("limits refill over time: %d", st)
	}
}

// X-Real-IP 只在对端是本机回环 (nginx 反代) 时采信, 公网直连伪造无效。
func TestClientIPTrustsXRealIPOnlyFromLoopback(t *testing.T) {
	for _, c := range []struct{ remote, hdr, want string }{
		{"127.0.0.1:5555", "203.0.113.9", "203.0.113.9"},
		{"[::1]:5555", "2001:db8::1", "2001:db8::1"},
		{"127.0.0.1:5555", "", "127.0.0.1"},
		{"127.0.0.1:5555", "junk", "127.0.0.1"},
		{"198.51.100.7:5555", "203.0.113.9", "198.51.100.7"},
	} {
		r := httptest.NewRequest("POST", "/api/provision", nil)
		r.RemoteAddr = c.remote
		if c.hdr != "" {
			r.Header.Set("X-Real-IP", c.hdr)
		}
		if got := clientIP(r); got != c.want {
			t.Errorf("clientIP(%s, %q) = %s, want %s", c.remote, c.hdr, got, c.want)
		}
	}
}

// SEC-7 / F3: -check 只读校验配置与租约库, 不改任何文件; 配置写错 / 租约库全坏 → 非 0。
func TestCheckFlag(t *testing.T) {
	h := newHarness(t)
	_, _ = h.provision(req(newInstallID(t)))
	h.stop()
	dir := filepath.Dir(h.cfg.LeasesFile)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.json", fmt.Sprintf(`{"frpServerAddr":"a","frpToken":"x","portStart":16000,"portEnd":16049,
		"pluginMode":"enforce","leasesFile":%q}`, h.cfg.LeasesFile))
	var out bytes.Buffer
	if rc := runCheck(good, &out); rc != 0 || !strings.Contains(out.String(), "生效 1 条") {
		t.Fatalf("good config: rc=%d %s", rc, out.String())
	}
	out.Reset()
	if rc := runCheck(write("typo.json", `{"frpServerAddr":"a","frpToken":"x","pluginMode":"enforced"}`), &out); rc == 0 {
		t.Fatalf("typo must fail: %s", out.String())
	}
	// 主文件坏了 (.bak 好): 检查通过, 但绝不挪动/改写任何文件
	os.WriteFile(h.cfg.LeasesFile, []byte("{garbage"), 0o600)
	before, _ := os.ReadDir(dir)
	out.Reset()
	if rc := runCheck(good, &out); rc != 0 {
		t.Fatalf("corrupt main + good .bak must pass the check: %s", out.String())
	}
	after, _ := os.ReadDir(dir)
	if len(before) != len(after) {
		t.Fatal("-check must not create or move files")
	}
	if b, _ := os.ReadFile(h.cfg.LeasesFile); string(b) != "{garbage" {
		t.Fatal("-check must not rewrite leases.json")
	}
	os.WriteFile(h.cfg.LeasesFile+".bak", []byte("{garbage"), 0o600)
	out.Reset()
	if rc := runCheck(good, &out); rc == 0 || !strings.Contains(out.String(), "租约库") {
		t.Fatalf("broken store must fail the check: %s", out.String())
	}
}

// SEC-7 / F3: 租约库打不开 (主文件与 .bak 都坏) → 以前 log.Fatal, frps 插件不通 = 所有新注册 (含老客户端
// 重连) 被拒。现在: 进程不退出, 插件照常应答 (不校验租约, 形态检查照旧), 发码 503, health 503 (真跑 main)。
func TestDegradedModeKeepsPluginAnswering(t *testing.T) {
	dir := t.TempDir()
	leases := filepath.Join(dir, "leases.json")
	os.WriteFile(leases, []byte("{garbage"), 0o600)
	os.WriteFile(leases+".bak", []byte("{garbage"), 0o600)
	pub, plug := freeTCPAddr(t), freeTCPAddr(t)
	cfg := filepath.Join(dir, "prov.json")
	os.WriteFile(cfg, []byte(fmt.Sprintf(`{"listen":%q,"frpServerAddr":"127.0.0.1","frpServerPort":7000,"frpToken":"x",
		"portStart":26000,"portEnd":26009,"pluginListen":%q,"pluginMode":"enforce"}`, pub, plug)), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProvisiondMain$")
	cmd.Env = append(os.Environ(), "PROVISIOND_HELPER_CFG="+cfg)
	var out syncBuffer // 子进程输出由 exec 的拷贝 goroutine 写, 测试同时在读
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer cmd.Process.Kill()
	h := &harness{t: t}
	var pr pluginResult
	waitCond(t, 15*time.Second, "plugin answers in degraded mode", func() bool {
		select {
		case err := <-exited:
			t.Fatalf("provisiond exited on a broken lease store: %v\n%s", err, out.String())
		default:
		}
		if _, err := http.Get("http://" + plug + "/"); err != nil {
			return false
		}
		pr = h.pluginAt(t, "http://"+plug, newProxyBody("tcp", 26003, nil))
		return true
	})
	mustAllow(t, pr, "old client re-registering while the lease store is broken")
	if r := h.pluginAt(t, "http://"+plug, newProxyBody("tcp", 0, nil)); !r.resp.Reject {
		t.Fatal("shape checks still apply in degraded enforce mode")
	}
	resp, err := http.Post("http://"+pub+"/api/provision", "application/json", strings.NewReader(`{"client":"425fd6813423"}`))
	if err != nil || resp.StatusCode != 503 {
		t.Fatalf("degraded provision must be 503: %v", err)
	}
	resp.Body.Close()
	resp, err = http.Get("http://" + pub + "/api/health")
	if err != nil || resp.StatusCode != 503 {
		t.Fatalf("degraded health must be 503: %v", err)
	}
	resp.Body.Close()
	if !strings.Contains(out.String(), "降级模式") {
		t.Fatalf("degraded mode not logged:\n%s", out.String())
	}
	if m, _ := filepath.Glob(leases + ".corrupt-*"); len(m) != 0 {
		t.Fatal("degraded mode must not touch the broken files")
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("no exit after SIGTERM")
	}
}
