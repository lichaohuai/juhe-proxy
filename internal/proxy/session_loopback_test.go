//go:build loopback

// Session 端到端回环测试：真实的进程内 frp 客户端 + 子进程 frps 0.53.2 + 按约定实现的假 provisiond。
// 验证的是"接线"而不是纯函数：从发码请求字段、lease 元数据到达 frps 插件、SOCKS5 真正走通隧道，
// 到 frps 挂掉/重启、端口冲突、发码服务器宕机时 Session 的实际表现。
//
//	JUHE_FRPS_BIN=/path/to/frps-0.53.2 go test -race -tags loopback -run LoopbackSession -v ./internal/proxy/
package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"juheproxy/internal/proxycode"
)

func loopTiming() *timing {
	return &timing{
		Poll: 100 * time.Millisecond, Debounce: 500 * time.Millisecond,
		ProbeInterval: 2 * time.Second, ProbeRetry: 500 * time.Millisecond, ProbeTimeout: 3 * time.Second, ProbeFailLimit: 2,
		ConnectTimeout: 8 * time.Second, ReconnectTimeout: 30 * time.Second,
		ConflictWait: 150 * time.Second, AttemptReset: 2 * time.Minute, WallJump: 30 * time.Second,
		StopWait: 3 * time.Second,
		Backoff:  []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond, time.Second},
		Jitter:   backoffJitter,
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// fakeProvisiond 按约定实现 /api/provision：同一 installId → 同一端口/账号/令牌/代码；
// rotate 只在当前端口确实被占时换端口(账号密码 / 租约令牌一并换新)，否则 409 拒绝。
type fakeProvisiond struct {
	t        testing.TB
	srv      *httptest.Server
	frps     *testFrps
	plugin   *leasePlugin
	mu       sync.Mutex
	reqs     []ProvisionRequest
	leases   map[string]*fpLease
	status   int      // 非 0：直接返回这个状态码(模拟 403 等)
	tokens   []string // 按请求顺序下发的 frp token(用完后用正确 token)
	leaseTok []string // 按请求顺序下发的 leaseToken(用完后用租约里真正的令牌)
	port     int      // 非 0：新租约固定用这个端口
}

type fpLease struct {
	port                    int
	user, pass, token, code string
}

func newFakeProvisiond(t testing.TB, frps *testFrps, plugin *leasePlugin) *fakeProvisiond {
	fp := &fakeProvisiond{t: t, frps: frps, plugin: plugin, leases: map[string]*fpLease{}}
	fp.srv = httptest.NewServer(fp)
	t.Cleanup(fp.srv.Close)
	return fp
}

func (fp *fakeProvisiond) url() string { return fp.srv.URL + "/api/provision" }

func (fp *fakeProvisiond) requests() []ProvisionRequest {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]ProvisionRequest(nil), fp.reqs...)
}

func (fp *fakeProvisiond) code(l *fpLease) string {
	return proxycode.Encode(proxycode.Payload{Host: "127.0.0.1", Port: l.port, User: l.user, Pass: l.pass})
}

func (fp *fakeProvisiond) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req ProvisionRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	fp.mu.Lock()
	defer fp.mu.Unlock()
	n := len(fp.reqs)
	fp.reqs = append(fp.reqs, req)
	w.Header().Set("Content-Type", "application/json")
	if fp.status != 0 {
		w.WriteHeader(fp.status)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "授权码无效"})
		return
	}
	l := fp.leases[req.InstallID]
	isNew := false
	if l == nil {
		port := fp.port
		if port == 0 {
			port = freePort(fp.t)
		}
		l = &fpLease{port: port, user: "u_" + randHex(5), pass: randHex(16), token: randHex(16)}
		l.code = fp.code(l)
		fp.leases[req.InstallID] = l
		isNew = true
	} else if req.Rotate {
		if !portListening(l.port) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "当前端口未被占用，不需要更换"})
			return
		}
		l.port = freePort(fp.t)
		// 与真 provisiond 一致 (审查 SEC-3): 换端口时 user/pass/leaseToken 一并换新
		l.user, l.pass, l.token = "u_"+randHex(5), randHex(16), randHex(16)
		l.code = fp.code(l)
		isNew = true
	}
	if fp.plugin != nil {
		fp.plugin.setExpect(l.port, l.token)
	}
	frpToken := loopbackToken
	if n < len(fp.tokens) {
		frpToken = fp.tokens[n]
	}
	leaseTok := l.token
	if n < len(fp.leaseTok) {
		leaseTok = fp.leaseTok[n]
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":   true,
		"code": l.code,
		"frpc": map[string]any{
			"serverAddr": "127.0.0.1", "serverPort": fp.frps.bindPort, "token": frpToken,
			"remotePort": l.port, "socks5User": l.user, "socks5Pass": l.pass, "leaseToken": leaseTok,
		},
		"lease": map[string]any{"sticky": true, "new": isNew, "portBusy": portListening(l.port)},
	})
}

func (fp *fakeProvisiond) lease(installID string) fpLease {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return *fp.leases[installID]
}

func newLoopSession(t *testing.T, apiURL, installID string, tm *timing) (*Session, *recorder) {
	t.Helper()
	rec := &recorder{}
	s := NewSession(Options{
		APIURL: apiURL, InstallID: installID, ClientVersion: "loopback-test",
		OnChange: rec.onChange, timing: tm,
	})
	t.Cleanup(func() {
		s.Stop()
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.bad) > 0 {
			t.Errorf("running != (state==online) in OnChange: %v", rec.bad)
		}
	})
	return s, rec
}

func waitSession(t *testing.T, s *Session, timeout time.Duration, what string, cond func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st := s.Snapshot(); cond(st) {
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
	st := s.Snapshot()
	t.Fatalf("timeout(%v) waiting for %s; state=%s kind=%s title=%q hint=%q lastErr=%q\nlogs:\n%s", timeout, what,
		st.State, st.ErrKind, st.Title, st.Hint, st.LastError, strings.Join(s.Logs(), "\n"))
	return st
}

func assertNoSecrets(t *testing.T, s *Session, secrets ...string) {
	t.Helper()
	for _, l := range s.Logs() {
		for _, sec := range secrets {
			if sec != "" && strings.Contains(l, sec) {
				t.Fatalf("secret leaked into logs: %q", l)
			}
		}
	}
}

// start → online(发码字段、lease 元数据到达 frps、SOCKS5 走通、错误口令被拒)→ frps 被杀 → reconnecting
// (running=false、代码不变)→ frps 重启 → 无需操作自动 online → Stop <3s 且端口释放 → 重启 Session 代码不变。
func TestLoopbackSessionEndToEnd(t *testing.T) {
	origin := newOrigin(t)
	plugin := newLeasePlugin(t)
	frps := startFrps(t, frpsOpts{pluginAddr: plugin.addr()})
	prov := newFakeProvisiond(t, frps, plugin)
	installID := newInstallID()

	s, rec := newLoopSession(t, prov.url(), installID, loopTiming())
	start := time.Now()
	s.Start()
	st := waitSession(t, s, 15*time.Second, "online", isState(StateOnline))
	t.Logf("online in %v (port %d)", time.Since(start).Round(time.Millisecond), st.RemotePort)
	l := prov.lease(installID)
	if !st.Running || st.Code != l.code || st.RemotePort != l.port || !st.LeaseSticky || st.CodeChanged {
		t.Fatalf("online snapshot: %+v", st)
	}

	reqs := prov.requests()
	if len(reqs) != 1 {
		t.Fatalf("expected exactly 1 provision request, got %d", len(reqs))
	}
	r0 := reqs[0]
	if r0.InstallID != installID || r0.Rotate || r0.OS != runtime.GOOS || r0.Arch != runtime.GOARCH ||
		r0.ClientVersion != "loopback-test" || len(r0.Client) != 12 && r0.Client != "unknown" {
		t.Fatalf("provision request fields: %+v", r0)
	}
	if seen := plugin.seenLeases(); len(seen) == 0 || seen[len(seen)-1] != l.token {
		t.Fatalf("frps NewProxy plugin should have received metadatas[lease]=%s…, got %v", l.token[:6], len(seen))
	}

	body, err := socksGet(l.port, l.user, l.pass, origin.URL)
	if err != nil || body != "hello-through-frp" {
		t.Fatalf("socks5 via tunnel: body=%q err=%v", body, err)
	}
	if _, err := socksGet(l.port, l.user, "wrong-pass", origin.URL); err == nil {
		t.Fatal("wrong socks5 password must be rejected")
	}
	time.Sleep(2500 * time.Millisecond) // 至少跑过一轮周期探测
	if s.Snapshot().State != StateOnline {
		t.Fatalf("should stay online through end-to-end probes; logs:\n%s", strings.Join(s.Logs(), "\n"))
	}
	probed := false
	for _, line := range s.Logs() {
		if strings.Contains(line, "探测失败") {
			t.Fatalf("probe should succeed against a healthy tunnel: %s", line)
		}
		probed = probed || strings.Contains(line, "端到端探测通过")
	}
	if !probed {
		t.Fatal("the end-to-end SOCKS5 probe should have run and passed through the real tunnel")
	}

	// frps 挂了：去抖后 reconnecting，running=false，代码保持不变。
	frps.stop()
	lost := time.Now()
	st = waitSession(t, s, 5*time.Second, "reconnecting", isState(StateReconnecting))
	t.Logf("reconnecting after %v", time.Since(lost).Round(time.Millisecond))
	if st.Running || st.Code != l.code || st.Disconnects != 1 || st.ErrKind != ErrKindNetwork {
		t.Fatalf("reconnecting snapshot: %+v", st)
	}
	time.Sleep(1500 * time.Millisecond)
	if s.Snapshot().Running {
		t.Fatal("must not report running while frps is down")
	}

	// frps 回来：无需任何操作自动 online，不重新发码。
	frps.start()
	back := time.Now()
	st = waitSession(t, s, 30*time.Second, "online after frps restart", isState(StateOnline))
	t.Logf("online again %v after frps came back", time.Since(back).Round(time.Millisecond))
	if st.Code != l.code || st.RemotePort != l.port {
		t.Fatalf("code/port must not change across reconnect: %+v", st)
	}
	if n := len(prov.requests()); n != 1 {
		t.Fatalf("reconnect must not re-provision (requests=%d)", n)
	}
	body, err = socksGet(l.port, l.user, l.pass, origin.URL)
	if err != nil || body != "hello-through-frp" {
		t.Fatalf("socks5 after reconnect: body=%q err=%v", body, err)
	}

	// Stop：3s 内返回，frps 立即释放端口。
	stopAt := time.Now()
	s.Stop()
	if d := time.Since(stopAt); d > 3*time.Second {
		t.Fatalf("Stop took %v (>3s)", d)
	} else {
		t.Logf("Stop returned in %v", d.Round(time.Millisecond))
	}
	waitFor(t, 2*time.Second, "remote port released after Stop", func() bool { return !portListening(l.port) })
	if st := s.Snapshot(); st.State != StateIdle || st.Running {
		t.Fatalf("after Stop: %+v", st)
	}

	// 再次 Start：同一 installId → 同一端口和逐字节相同的代码。
	s.Start()
	st = waitSession(t, s, 15*time.Second, "online after restart", isState(StateOnline))
	if st.Code != l.code || st.RemotePort != l.port || st.CodeChanged {
		t.Fatalf("same installId must give the same code/port: %+v", st)
	}
	s.Stop()

	assertNoSecrets(t, s, loopbackToken, l.pass, l.token)
	want := "provisioning,connecting,online,reconnecting,online,idle,provisioning,connecting,online,idle"
	if got := strings.Join(statesStr(rec.states()), ","); got != want {
		t.Fatalf("state sequence:\n got %s\nwant %s", got, want)
	}
}

// 端口被另一个仍在线的客户端占着(模拟上次异常退出留下、还没过期的旧会话)：
// 显示"等待释放"提示、绝不报 online；旧会话释放后 frp 自动重试注册成功 → online，不换端口。
func TestLoopbackSessionConflictWaitsForRelease(t *testing.T) {
	origin := newOrigin(t)
	frps := startFrps(t, frpsOpts{})
	prov := newFakeProvisiond(t, frps, nil)
	prov.port = freePort(t)

	holder, err := newFrpTunnel(FrpcParams{ServerAddr: "127.0.0.1", ServerPort: frps.bindPort, Token: loopbackToken,
		RemotePort: prov.port, Socks5User: "old_user", Socks5Pass: "old_pass_secret"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Stop()
	waitFor(t, 10*time.Second, "holder online", func() bool { return holder.Status().running() })

	s, rec := newLoopSession(t, prov.url(), newInstallID(), loopTiming())
	s.Start()
	st := waitSession(t, s, 10*time.Second, "conflict hint", func(st Status) bool { return st.ErrKind == ErrKindConflict })
	if st.Running || !strings.Contains(st.Title, "等待服务器释放") || st.HintLevel != HintWarn {
		t.Fatalf("conflict snapshot: %+v", st)
	}
	time.Sleep(time.Second)
	holder.Stop()
	released := time.Now()
	st = waitSession(t, s, 45*time.Second, "online after release", isState(StateOnline))
	t.Logf("online %v after the old session released the port (frp retries every 30s)", time.Since(released).Round(time.Millisecond))
	if st.RemotePort != prov.port || st.CodeChanged {
		t.Fatalf("should come online on the same port without rotating: %+v", st)
	}
	for _, r := range prov.requests() {
		if r.Rotate {
			t.Fatal("must not rotate while the conflict resolves within the wait window")
		}
	}
	l := prov.lease(prov.requests()[0].InstallID)
	if body, err := socksGet(l.port, l.user, l.pass, origin.URL); err != nil || body != "hello-through-frp" {
		t.Fatalf("socks5 after conflict resolved: %q %v", body, err)
	}
	for _, x := range rec.states() {
		if x == StateError {
			t.Fatal("transient conflict must not become an error")
		}
	}
}

// 冲突持续超过等待上限 → rotate:true 一次 → 后端确认旧端口确实被占，换新端口(账号密码不变)→ 新端口 online，
// 代码变了(CodeChanged)；旧端口上的占用者不受影响。
func TestLoopbackSessionConflictRotates(t *testing.T) {
	origin := newOrigin(t)
	plugin := newLeasePlugin(t)
	frps := startFrps(t, frpsOpts{pluginAddr: plugin.addr()})
	prov := newFakeProvisiond(t, frps, plugin)
	prov.port = freePort(t)
	oldPort := prov.port

	holder, err := newFrpTunnel(FrpcParams{ServerAddr: "127.0.0.1", ServerPort: frps.bindPort, Token: loopbackToken,
		RemotePort: oldPort, Socks5User: "squatter", Socks5Pass: "squatter_secret"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Stop()
	waitFor(t, 10*time.Second, "holder online", func() bool { return holder.Status().running() })

	tm := loopTiming()
	tm.ConflictWait = 3 * time.Second
	installID := newInstallID()
	s, _ := newLoopSession(t, prov.url(), installID, tm)
	s.Start()
	st := waitSession(t, s, 25*time.Second, "online on rotated port", isState(StateOnline))
	l := prov.lease(installID)
	if st.RemotePort == oldPort || st.RemotePort != l.port || !st.CodeChanged || st.Code != l.code {
		t.Fatalf("rotated snapshot: %+v (old port %d)", st, oldPort)
	}
	reqs := prov.requests()
	if len(reqs) != 2 || reqs[0].Rotate || !reqs[1].Rotate {
		t.Fatalf("expected [rotate=false, rotate=true], got %+v", reqs)
	}
	if body, err := socksGet(l.port, l.user, l.pass, origin.URL); err != nil || body != "hello-through-frp" {
		t.Fatalf("socks5 on rotated port: %q %v", body, err)
	}
	if !holder.Status().running() {
		t.Fatal("the other client on the old port must be unaffected")
	}
}

// 启动时发码服务器连不上：一直带退避重试(reconnecting/network，不进 error)；发码服务器起来后自动 online。
func TestLoopbackSessionProvisiondDownAtStart(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	prov := &fakeProvisiond{t: t, frps: frps, leases: map[string]*fpLease{}}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t))) // 端口上现在没人监听

	s, rec := newLoopSession(t, "http://"+addr+"/api/provision", newInstallID(), loopTiming())
	s.Start()
	st := waitSession(t, s, 10*time.Second, "retrying provision", func(st Status) bool {
		return st.State == StateReconnecting && st.Attempt >= 3
	})
	if st.ErrKind != ErrKindNetwork || st.Running || !strings.Contains(st.Title, "发码服务器") {
		t.Fatalf("provisiond-down snapshot: %+v", st)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("re-listen %s: %v", addr, err)
	}
	prov.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: prov}}
	prov.srv.Start()
	defer prov.srv.Close()
	waitSession(t, s, 15*time.Second, "online after provisiond came up", isState(StateOnline))
	if rec.sawKind(StateError, ErrKindNetwork) {
		t.Fatal("network trouble must never become an error state")
	}
}

// 403：error(license)，不自动重试。
func TestLoopbackSessionLicense403(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	prov := newFakeProvisiond(t, frps, nil)
	prov.status = http.StatusForbidden
	s, _ := newLoopSession(t, prov.url(), newInstallID(), loopTiming())
	s.Start()
	st := waitSession(t, s, 5*time.Second, "license error", isState(StateError))
	if st.ErrKind != ErrKindLicense || st.Hint != "授权码无效" {
		t.Fatalf("403 snapshot: %+v", st)
	}
	time.Sleep(2 * time.Second)
	if n := len(prov.requests()); n != 1 {
		t.Fatalf("license error must not retry automatically (requests=%d)", n)
	}
}

// 后端给的 frp token 不对(服务端换过 token)：真实 frp 日志里识别出"登录被拒"，重新发码拿到正确 token 后上线。
func TestLoopbackSessionBadFrpTokenReprovisions(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	prov := newFakeProvisiond(t, frps, nil)
	prov.tokens = []string{"stale-token-0000"}
	s, _ := newLoopSession(t, prov.url(), newInstallID(), loopTiming())
	s.Start()
	waitSession(t, s, 15*time.Second, "online after re-provision", isState(StateOnline))
	if n := len(prov.requests()); n != 2 {
		t.Fatalf("expected exactly one re-provision after login rejection, requests=%d", n)
	}
	assertNoSecrets(t, s, "stale-token-0000", loopbackToken)
}

// frps 的租约插件拒绝了代理注册(下发的 leaseToken 过期)：连接超时后重启隧道并顺便重新发码，拿到正确令牌后上线。
func TestLoopbackSessionLeaseRejectedReprovisions(t *testing.T) {
	plugin := newLeasePlugin(t)
	frps := startFrps(t, frpsOpts{pluginAddr: plugin.addr()})
	prov := newFakeProvisiond(t, frps, plugin)
	prov.leaseTok = []string{"ffffffffffffffffffffffffffffffff"}
	tm := loopTiming()
	tm.ConnectTimeout = 2 * time.Second
	installID := newInstallID()
	s, _ := newLoopSession(t, prov.url(), installID, tm)
	s.Start()
	waitSession(t, s, 5*time.Second, "rejected registration visible", func(st Status) bool {
		return strings.Contains(st.Hint, "lease token mismatch")
	})
	waitSession(t, s, 20*time.Second, "online after re-provision", isState(StateOnline))
	seen := plugin.seenLeases()
	l := prov.lease(installID)
	if len(seen) < 2 || seen[0] != "ffffffffffffffffffffffffffffffff" || seen[len(seen)-1] != l.token {
		t.Fatalf("plugin should see the stale token first and the real one last: %d entries", len(seen))
	}
	if n := len(prov.requests()); n < 2 {
		t.Fatalf("expected a re-provision, requests=%d", n)
	}
}

// 反复 Start/Stop 后 goroutine 数回到基线(frp 客户端、探测、actor 都收干净了)。
func TestLoopbackSessionStopNoGoroutineLeak(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	prov := newFakeProvisiond(t, frps, nil)
	s, _ := newLoopSession(t, prov.url(), newInstallID(), loopTiming())

	cycle := func() {
		s.Start()
		waitSession(t, s, 15*time.Second, "online", isState(StateOnline))
		time.Sleep(300 * time.Millisecond)
		start := time.Now()
		s.Stop()
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("Stop took %v", d)
		}
	}
	cycle() // 预热：frp / net/http 的惰性全局 goroutine
	time.Sleep(time.Second)
	base := runtime.NumGoroutine()
	for i := 0; i < 3; i++ {
		cycle()
	}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > base+2 {
		time.Sleep(100 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > base+2 {
		var b strings.Builder
		_ = pprof.Lookup("goroutine").WriteTo(&b, 1)
		t.Fatalf("goroutine leak: baseline %d, now %d\n%s", base, n, b.String())
	} else {
		t.Logf("goroutines: baseline %d, after 3 start/stop cycles %d", base, n)
	}
}

// 老后端(不认 installId、每次随机分配)的兼容路径：Provision 旧签名只带老 client 字段，
// 拿到的固定参数交给 Session 跑，照样能上线、经 SOCKS5 出网、Stop 后端口立即释放。
func TestLoopbackLegacyProvisionFixedParams(t *testing.T) {
	origin := newOrigin(t)
	frps := startFrps(t, frpsOpts{})
	prov := newFakeProvisiond(t, frps, nil)
	params, code, err := Provision(prov.url(), "", "abcdefabcdef")
	if err != nil {
		t.Fatal(err)
	}
	if r := prov.requests()[0]; r.Client != "abcdefabcdef" || r.InstallID != "" {
		t.Fatalf("legacy Provision should send only the old client id: %+v", r)
	}
	lease := Lease{Params: params, Code: code}
	sess := NewSession(Options{
		Provisioner: ProvisionerFunc(func(ctx context.Context, rotate bool) (Lease, error) {
			if rotate {
				return Lease{}, &ProvisionError{Kind: ErrKindRejected, Msg: "固定参数模式不能换端口"}
			}
			return lease, nil
		}),
	})
	sess.Start()
	waitFor(t, 15*time.Second, "online", func() bool { return sess.Running() })
	if sess.Code() != code {
		t.Fatalf("code mismatch")
	}
	if body, err := socksGet(params.RemotePort, params.Socks5User, params.Socks5Pass, origin.URL); err != nil || body != "hello-through-frp" {
		t.Fatalf("socks5 via fixed-params tunnel: %q %v", body, err)
	}
	sess.Stop()
	waitFor(t, 2*time.Second, "port released", func() bool { return !portListening(params.RemotePort) })
}
