package proxy

// Session 状态机单元测试：用假隧道 + 假发码，毫秒级时间参数，确定性地走遍各条转移。
// 真实 frp / frps 的接线测试在 session_loopback_test.go(build tag loopback)。

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	frpproxy "github.com/fatedier/frp/client/proxy"
)

type fakeTunnel struct {
	p       FrpcParams
	mu      sync.Mutex
	st      tunnelStatus
	done    chan struct{}
	stopped atomic.Bool
}

func (f *fakeTunnel) Status() tunnelStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st
}
func (f *fakeTunnel) Done() <-chan struct{} { return f.done }
func (f *fakeTunnel) Stop()                 { f.stopped.Store(true) }
func (f *fakeTunnel) set(st tunnelStatus) {
	f.mu.Lock()
	f.st = st
	f.mu.Unlock()
}

var (
	stRunning   = tunnelStatus{Ctl: ctlUp, Phase: frpproxy.ProxyPhaseRunning}
	stLost      = tunnelStatus{Ctl: ctlLost}
	stConflict  = tunnelStatus{Ctl: ctlUp, Phase: frpproxy.ProxyPhaseStartErr, ProxyErr: "proxy [wxbot-socks5-16001] already exists"}
	stPortUnav  = tunnelStatus{Ctl: ctlUp, Phase: frpproxy.ProxyPhaseStartErr, ProxyErr: "port unavailable"}
	stAuthError = tunnelStatus{Ctl: ctlNone, LoginErr: "token in login doesn't match token from configuration", AuthFailed: true}
)

// fakeFactory 记录每条被创建的隧道；initial 决定新隧道的初始状态。
type fakeFactory struct {
	mu      sync.Mutex
	tunnels []*fakeTunnel
	initial func(n int, p FrpcParams) tunnelStatus
}

func (ff *fakeFactory) new(p FrpcParams, _ func(string)) (tunnel, error) {
	ff.mu.Lock()
	defer ff.mu.Unlock()
	ft := &fakeTunnel{p: p, done: make(chan struct{}), st: tunnelStatus{Ctl: ctlNone}}
	if ff.initial != nil {
		ft.st = ff.initial(len(ff.tunnels), p)
	}
	ff.tunnels = append(ff.tunnels, ft)
	return ft, nil
}

func (ff *fakeFactory) count() int {
	ff.mu.Lock()
	defer ff.mu.Unlock()
	return len(ff.tunnels)
}

func (ff *fakeFactory) last() *fakeTunnel {
	ff.mu.Lock()
	defer ff.mu.Unlock()
	if len(ff.tunnels) == 0 {
		return nil
	}
	return ff.tunnels[len(ff.tunnels)-1]
}

type fakeProv struct {
	mu    sync.Mutex
	calls []bool // 每次调用的 rotate
	fn    func(n int, rotate bool) (Lease, error)
}

func (fp *fakeProv) Provision(ctx context.Context, rotate bool) (Lease, error) {
	fp.mu.Lock()
	n := len(fp.calls)
	fp.calls = append(fp.calls, rotate)
	fp.mu.Unlock()
	return fp.fn(n, rotate)
}

func (fp *fakeProv) rotates() []bool {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]bool(nil), fp.calls...)
}

func testLease(port int, code string) Lease {
	return Lease{
		Params: FrpcParams{ServerAddr: "127.0.0.1", ServerPort: 7000, Token: "tok-secret", RemotePort: port,
			Socks5User: "u_t", Socks5Pass: "pw-secret", LeaseToken: "0123456789abcdef0123456789abcdef"},
		Code: code,
		Info: LeaseInfo{Sticky: true},
	}
}

func fastTiming() *timing {
	return &timing{
		Poll: 5 * time.Millisecond, Debounce: 40 * time.Millisecond,
		ProbeInterval: time.Hour, ProbeRetry: 20 * time.Millisecond, ProbeTimeout: 200 * time.Millisecond, ProbeFailLimit: 2,
		ConnectTimeout: 300 * time.Millisecond, ReconnectTimeout: 400 * time.Millisecond,
		ConflictWait: 250 * time.Millisecond, AttemptReset: time.Hour, WallJump: 30 * time.Second,
		StopWait: time.Second,
		Backoff:  []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 40 * time.Millisecond},
	}
}

// recorder 收集 OnChange 回调，并检查不变量 running == (state == online)。
type recorder struct {
	mu  sync.Mutex
	all []Status
	bad []string
}

func (r *recorder) onChange(st Status) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all = append(r.all, st)
	if st.Running != (st.State == StateOnline) {
		r.bad = append(r.bad, string(st.State))
	}
}

func (r *recorder) states() []State {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []State
	for _, st := range r.all {
		if len(out) == 0 || out[len(out)-1] != st.State {
			out = append(out, st.State)
		}
	}
	return out
}

func (r *recorder) sawKind(state State, kind ErrKind) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, st := range r.all {
		if st.State == state && st.ErrKind == kind {
			return true
		}
	}
	return false
}

func newTestSession(t *testing.T, prov Provisioner, ff *fakeFactory) (*Session, *recorder) {
	t.Helper()
	rec := &recorder{}
	s := NewSession(Options{
		Provisioner: prov, InstallID: "0123456789abcdef0123456789abcdef",
		OnChange: rec.onChange, newTunnel: ff.new, timing: fastTiming(),
	})
	t.Cleanup(func() {
		s.Stop()
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.bad) > 0 {
			t.Errorf("OnChange 中 running != (state==online): %v", rec.bad)
		}
	})
	return s, rec
}

func waitSnap(t *testing.T, s *Session, what string, cond func(Status) bool) Status {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := s.Snapshot(); cond(st) {
			return st
		}
		time.Sleep(2 * time.Millisecond)
	}
	st := s.Snapshot()
	t.Fatalf("timeout waiting for %s; state=%s kind=%s title=%s\nlogs:\n%s", what, st.State, st.ErrKind, st.Title,
		strings.Join(s.Logs(), "\n"))
	return st
}

func isState(state State) func(Status) bool {
	return func(st Status) bool { return st.State == state }
}

// 正常路径：idle → provisioning → connecting → online；掉线去抖后 reconnecting(代码不变、running=false)；
// frp 自己重连回来 → online，不重新发码、不重建隧道。
func TestSessionOnlineLostRecovered(t *testing.T) {
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(16001, "CODE-A"), nil }}
	ff := &fakeFactory{}
	s, rec := newTestSession(t, prov, ff)

	if st := s.Snapshot(); st.State != StateIdle || st.Running {
		t.Fatalf("初始应为 idle: %+v", st)
	}
	s.Start()
	s.Start() // 重复 Start 无副作用
	waitSnap(t, s, "connecting", isState(StateConnecting))
	ff.last().set(stRunning)
	st := waitSnap(t, s, "online", isState(StateOnline))
	if !st.Running || st.Code != "CODE-A" || st.RemotePort != 16001 || !st.LeaseSticky || st.CodeChanged {
		t.Fatalf("online 快照不对: %+v", st)
	}
	if st.InstallIDShort != "01234567" {
		t.Fatalf("InstallIDShort: %q", st.InstallIDShort)
	}
	if !strings.Contains(st.Hint, "代码是固定的") {
		t.Fatalf("粘性租约上线提示应说明代码固定: %q", st.Hint)
	}

	ff.last().set(stLost)
	time.Sleep(15 * time.Millisecond) // 去抖期内仍算在线
	if !s.Running() {
		t.Fatal("去抖期内不应立即判掉线")
	}
	st = waitSnap(t, s, "reconnecting", isState(StateReconnecting))
	if st.Running || st.Code != "CODE-A" || st.Disconnects != 1 || st.ErrKind != ErrKindNetwork {
		t.Fatalf("reconnecting 快照不对: %+v", st)
	}
	ff.last().set(stRunning)
	waitSnap(t, s, "online again", isState(StateOnline))
	if n := len(prov.rotates()); n != 1 {
		t.Fatalf("frp 自己重连回来不应重新发码，发码次数=%d", n)
	}
	if ff.count() != 1 {
		t.Fatalf("frp 自己重连回来不应重建隧道，隧道数=%d", ff.count())
	}
	want := []State{StateProvisioning, StateConnecting, StateOnline, StateReconnecting, StateOnline}
	if got := rec.states(); strings.Join(statesStr(got), ",") != strings.Join(statesStr(want), ",") {
		t.Fatalf("状态序列 got %v want %v", got, want)
	}

	start := time.Now()
	s.Stop()
	if time.Since(start) > time.Second {
		t.Fatalf("Stop 太慢: %v", time.Since(start))
	}
	if st := s.Snapshot(); st.State != StateIdle || st.Running {
		t.Fatalf("Stop 后应为 idle: %+v", st)
	}
	if !ff.last().stopped.Load() {
		t.Fatal("Stop 应停掉隧道")
	}
}

func statesStr(ss []State) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = string(s)
	}
	return out
}

// 老后端(非粘性，每次随机端口)：上线提示不能承诺代码固定。
func TestSessionLegacyBackendHint(t *testing.T) {
	legacy := testLease(16001, "CODE")
	legacy.Info = LeaseInfo{}
	legacy.Params.LeaseToken = ""
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return legacy, nil }}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "online", isState(StateOnline))
	if st.LeaseSticky || strings.Contains(st.Hint, "代码是固定的") || !strings.Contains(st.Hint, "代码会变化") {
		t.Fatalf("非粘性租约提示不对: %+v", st)
	}
}

// 租约令牌接线：Session 交给隧道工厂的参数带着 leaseToken，且真实 buildFrpConfig 把它放进 metadatas["lease"]；
// 没有令牌(老后端)时不带 metadatas。
func TestSessionLeaseTokenWiring(t *testing.T) {
	lease := testLease(16005, "CODE")
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return lease, nil }}
	var captured atomic.Value
	ff := &fakeFactory{}
	s, _ := newTestSession(t, prov, ff)
	s.newTunnel = func(p FrpcParams, logf func(string)) (tunnel, error) {
		_, pxy, err := buildFrpConfig(p) // 与生产 newFrpTunnel 同一个构造函数
		if err != nil {
			return nil, err
		}
		captured.Store(pxy.Metadatas)
		return ff.new(p, logf)
	}
	s.Start()
	waitSnap(t, s, "connecting", isState(StateConnecting))
	md, _ := captured.Load().(map[string]string)
	if md[leaseMetaKey] != lease.Params.LeaseToken {
		t.Fatalf("proxy metadatas 应带 lease 令牌: %v", md)
	}
	if ff.last().p.LeaseToken != lease.Params.LeaseToken {
		t.Fatal("隧道参数应带 lease 令牌")
	}

	common, pxy, err := buildFrpConfig(FrpcParams{ServerAddr: "1.2.3.4", ServerPort: 7000, Token: "t", RemotePort: 16009, Socks5User: "u", Socks5Pass: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if pxy.Metadatas != nil {
		t.Fatalf("无令牌时不应带 metadatas: %v", pxy.Metadatas)
	}
	if pxy.Name != "wxbot-socks5-16009" || pxy.RemotePort != 16009 || *common.LoginFailExit ||
		common.Transport.TCPMuxKeepaliveInterval != tcpMuxKeepalive || common.WebServer.Port != 0 {
		t.Fatalf("frp 配置不对: name=%s remote=%d loginFailExit=%v keepalive=%d web=%d", pxy.Name, pxy.RemotePort,
			*common.LoginFailExit, common.Transport.TCPMuxKeepaliveInterval, common.WebServer.Port)
	}
}

// 403：进 error(license)，不再重试。
func TestSessionLicenseErrorNoRetry(t *testing.T) {
	prov := &fakeProv{fn: func(int, bool) (Lease, error) {
		return Lease{}, &ProvisionError{Kind: ErrKindLicense, Status: 403, Msg: "授权码无效"}
	}}
	s, _ := newTestSession(t, prov, &fakeFactory{})
	s.Start()
	st := waitSnap(t, s, "error", isState(StateError))
	if st.ErrKind != ErrKindLicense || st.Title != "授权无效" || st.Hint != "授权码无效" || st.HintLevel != HintError {
		t.Fatalf("license 错误快照不对: %+v", st)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(prov.rotates()); n != 1 {
		t.Fatalf("授权错误不应自动重试，发码次数=%d", n)
	}
	// 用户点「重试」会重新开始
	s.Retry()
	waitSnap(t, s, "error again", func(st Status) bool { return st.State == StateError && len(prov.rotates()) == 2 })
}

// 没配后端地址：Start 直接进 error(config)。
func TestSessionConfigError(t *testing.T) {
	s := NewSession(Options{})
	s.Start()
	st := s.Snapshot()
	if st.State != StateError || st.ErrKind != ErrKindConfig {
		t.Fatalf("应为 error(config): %+v", st)
	}
	s.Stop()
}

// 发码服务器连不上：一直带退避重试(reconnecting + NextRetryAt，不进 error)，恢复后上线。
func TestSessionProvisionNetworkRetriesForever(t *testing.T) {
	var up atomic.Bool
	prov := &fakeProv{fn: func(n int, _ bool) (Lease, error) {
		if !up.Load() {
			return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Msg: "连接后端失败: connection refused"}
		}
		return testLease(16001, "CODE"), nil
	}}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, rec := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "retrying", func(st Status) bool { return st.State == StateReconnecting && st.Attempt >= 3 })
	if st.ErrKind != ErrKindNetwork || st.Running {
		t.Fatalf("发码失败重试中快照不对: %+v", st)
	}
	if !rec.sawKind(StateReconnecting, ErrKindNetwork) {
		t.Fatal("应经过 reconnecting(network)")
	}
	sawNext := false
	rec.mu.Lock()
	for _, x := range rec.all {
		if !x.NextRetryAt.IsZero() {
			sawNext = true
		}
	}
	rec.mu.Unlock()
	if !sawNext {
		t.Fatal("退避等待时应给出 NextRetryAt")
	}
	up.Store(true)
	waitSnap(t, s, "online", isState(StateOnline))
	for _, x := range rec.states() {
		if x == StateError {
			t.Fatal("网络问题不应进入 error")
		}
	}
}

// 已经拿到过线路参数时，Stop/Start 期间发码服务器宕机：直接沿用内存里的参数，隧道照常上线。
func TestSessionUsesCachedLeaseWhenProvisiondDown(t *testing.T) {
	var down atomic.Bool
	prov := &fakeProv{fn: func(int, bool) (Lease, error) {
		if down.Load() {
			return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Msg: "down"}
		}
		return testLease(16001, "CODE"), nil
	}}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "online", isState(StateOnline))
	s.Stop()
	down.Store(true)
	s.Start()
	st := waitSnap(t, s, "online with cached lease", isState(StateOnline))
	if st.Code != "CODE" || st.RemotePort != 16001 {
		t.Fatalf("应沿用上次参数: %+v", st)
	}
}

// 登录被拒(token 变了)：立刻重新发码一次；拿到新 token 就上线。
func TestSessionAuthFailureReprovisions(t *testing.T) {
	prov := &fakeProv{fn: func(n int, _ bool) (Lease, error) { return testLease(16001, "CODE"), nil }}
	ff := &fakeFactory{initial: func(n int, _ FrpcParams) tunnelStatus {
		if n == 0 {
			return stAuthError
		}
		return stRunning
	}}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "online", isState(StateOnline))
	if n := len(prov.rotates()); n != 2 {
		t.Fatalf("登录被拒应重新发码一次，发码次数=%d", n)
	}
}

// 一直被拒：按退避一直重试(reconnecting/auth)，不进 error——服务端修好后自己恢复。
func TestSessionAuthFailurePersistentKeepsRetrying(t *testing.T) {
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(16001, "CODE"), nil }}
	var fixed atomic.Bool
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus {
		if fixed.Load() {
			return stRunning
		}
		return stAuthError
	}}
	s, rec := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "auth retrying", func(st Status) bool { return len(prov.rotates()) >= 4 })
	if !rec.sawKind(StateReconnecting, ErrKindAuth) {
		t.Fatal("应显示 reconnecting(auth)")
	}
	if st := s.Snapshot(); st.State == StateError {
		t.Fatalf("登录被拒不应进 error: %+v", st)
	}
	fixed.Store(true)
	waitSnap(t, s, "online after fix", isState(StateOnline))
}

// 端口冲突：先显示"等待释放"(conflict 提示，不算上线)，旧连接释放后自动上线，不换端口。
func TestSessionConflictWaitsThenOnline(t *testing.T) {
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(16001, "CODE"), nil }}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stConflict }}
	s, _ := newTestSession(t, prov, ff)
	s.timing().ConflictWait = time.Hour
	s.Start()
	st := waitSnap(t, s, "conflict waiting", func(st Status) bool { return st.ErrKind == ErrKindConflict })
	if st.State != StateConnecting || st.Running || !strings.Contains(st.Title, "等待服务器释放") {
		t.Fatalf("冲突等待快照不对: %+v", st)
	}
	time.Sleep(50 * time.Millisecond) // 超过 ConnectTimeout 也不应重启(冲突不计入连接超时)
	if ff.count() != 1 {
		t.Fatalf("冲突等待期间不应重建隧道: %d", ff.count())
	}
	ff.last().set(stRunning)
	st = waitSnap(t, s, "online", isState(StateOnline))
	if st.ErrKind != ErrKindNone || st.CodeChanged || len(prov.rotates()) != 1 {
		t.Fatalf("冲突解除后应原端口上线: %+v rotates=%v", st, prov.rotates())
	}
}

// 冲突超过等待上限 → rotate:true 换端口 → 新端口上线，代码变了要提示重新粘贴。
func TestSessionConflictRotatesOnce(t *testing.T) {
	prov := &fakeProv{fn: func(n int, rotate bool) (Lease, error) {
		if rotate {
			return testLease(16002, "CODE-NEW"), nil
		}
		return testLease(16001, "CODE-OLD"), nil
	}}
	ff := &fakeFactory{initial: func(_ int, p FrpcParams) tunnelStatus {
		if p.RemotePort == 16001 {
			return stConflict
		}
		return stRunning
	}}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "online on new port", isState(StateOnline))
	if st.RemotePort != 16002 || st.Code != "CODE-NEW" || !st.CodeChanged || st.HintLevel != HintWarn {
		t.Fatalf("换端口后快照不对: %+v", st)
	}
	if got := prov.rotates(); len(got) != 2 || got[0] || !got[1] {
		t.Fatalf("应恰好一次 rotate:true，实际 %v", got)
	}
}

// frp 每 30s 重发注册时会短暂处于 "wait start"：这不算冲突解除，等待计时不能被它清零，
// 否则永远等不到换端口。
func TestSessionConflictTimerSurvivesRetryPhase(t *testing.T) {
	prov := &fakeProv{fn: func(n int, rotate bool) (Lease, error) {
		if rotate {
			return testLease(16002, "CODE-NEW"), nil
		}
		return testLease(16001, "CODE-OLD"), nil
	}}
	ff := &fakeFactory{initial: func(_ int, p FrpcParams) tunnelStatus {
		if p.RemotePort == 16001 {
			return stConflict
		}
		return stRunning
	}}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "conflict", func(st Status) bool { return st.ErrKind == ErrKindConflict })
	first := ff.last()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		waitStart := tunnelStatus{Ctl: ctlUp, Phase: frpproxy.ProxyPhaseWaitStart}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(7 * time.Millisecond):
			}
			if i%2 == 0 {
				first.set(waitStart)
			} else {
				first.set(stConflict)
			}
		}
	}()
	st := waitSnap(t, s, "rotated despite retry phases", func(st Status) bool { return st.State == StateOnline })
	if st.RemotePort != 16002 || ff.count() != 2 {
		t.Fatalf("应换端口上线且中途不因连接超时重启: %+v tunnels=%d", st, ff.count())
	}
}

// 换过一次端口仍冲突 → error(conflict)，不无限换。
func TestSessionConflictAfterRotateIsError(t *testing.T) {
	prov := &fakeProv{fn: func(n int, rotate bool) (Lease, error) {
		if rotate {
			return testLease(16002, "CODE-NEW"), nil
		}
		return testLease(16001, "CODE-OLD"), nil
	}}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stConflict }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "error conflict", isState(StateError))
	if st.ErrKind != ErrKindConflict {
		t.Fatalf("应为 error(conflict): %+v", st)
	}
	if got := prov.rotates(); len(got) != 2 || !got[1] {
		t.Fatalf("应只换一次端口: %v", got)
	}
}

// 后端不同意换端口(端口其实没被占)：继续用原线路；冲突还在就进 error(conflict)。
func TestSessionRotateRefusedKeepsLease(t *testing.T) {
	prov := &fakeProv{fn: func(n int, rotate bool) (Lease, error) {
		if rotate {
			return Lease{}, &ProvisionError{Kind: ErrKindRejected, Status: 409, Msg: "端口未被占用"}
		}
		return testLease(16001, "CODE"), nil
	}}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stConflict }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "error conflict", isState(StateError))
	if st.ErrKind != ErrKindConflict || st.RemotePort != 16001 || ff.count() != 2 {
		t.Fatalf("rotate 被拒后应再用原线路试一次: %+v tunnels=%d", st, ff.count())
	}
}

// port unavailable：不等，立即换端口。
func TestSessionPortUnavailableRotatesImmediately(t *testing.T) {
	prov := &fakeProv{fn: func(n int, rotate bool) (Lease, error) {
		if rotate {
			return testLease(16003, "CODE-NEW"), nil
		}
		return testLease(16001, "CODE-OLD"), nil
	}}
	ff := &fakeFactory{initial: func(_ int, p FrpcParams) tunnelStatus {
		if p.RemotePort == 16001 {
			return stPortUnav
		}
		return stRunning
	}}
	s, _ := newTestSession(t, prov, ff)
	s.timing().ConflictWait = time.Hour
	s.Start()
	st := waitSnap(t, s, "online new port", isState(StateOnline))
	if st.RemotePort != 16003 {
		t.Fatalf("应换到新端口: %+v", st)
	}
}

// 连不上 frps(登录一直网络失败)：超过连接超时就重启隧道(退避)，一直重试、不进 error，不重新发码。
func TestSessionConnectTimeoutRestartsWithBackoff(t *testing.T) {
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(16001, "CODE"), nil }}
	var serverUp atomic.Bool
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus {
		if serverUp.Load() {
			return stRunning
		}
		return tunnelStatus{Ctl: ctlNone, LoginErr: "dial tcp 127.0.0.1:7000: connect: connection refused"}
	}}
	s, rec := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "connecting hint", func(st Status) bool {
		return st.State == StateConnecting && strings.Contains(st.Hint, "connection refused")
	})
	if st.HintLevel != HintWarn {
		t.Fatalf("连不上时提示应为 warn: %+v", st)
	}
	waitSnap(t, s, "restarts", func(Status) bool { return ff.count() >= 3 })
	st = s.Snapshot()
	if st.State != StateReconnecting || st.Attempt < 2 || st.Running {
		t.Fatalf("重启中应为 reconnecting 且 attempt 递增: %+v", st)
	}
	if n := len(prov.rotates()); n != 1 {
		t.Fatalf("连不上 frps 不应重新发码: %d", n)
	}
	if !ff.tunnels[0].stopped.Load() {
		t.Fatal("超时的隧道应被停掉")
	}
	serverUp.Store(true)
	waitSnap(t, s, "online", isState(StateOnline))
	if rec.sawKind(StateError, ErrKindNetwork) {
		t.Fatal("网络问题不应进 error")
	}
}

// 在线时端到端探测：连上了但认证失败(端口上已不是我们的隧道 / 隧道后半段坏了)连续 2 次 → 重启隧道。
// 从没探通过、而且是连不上(dial 失败)的不算(可能是本机防火墙)。
func TestSessionProbeFailureRestartsTunnel(t *testing.T) {
	bad := &fakeSocks{method: 0x02, user: "someone-else", pass: "x"}
	port := startFakeSocks(t, bad)
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(port, "CODE"), nil }}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "restarted by probe", func(Status) bool { return ff.count() >= 2 })
	if !ff.tunnels[0].stopped.Load() {
		t.Fatal("探测失败的隧道应被停掉")
	}
	found := false
	for _, l := range s.Logs() {
		if strings.Contains(l, "端到端探测失败") {
			found = true
		}
		if strings.Contains(l, "pw-secret") || strings.Contains(l, "tok-secret") {
			t.Fatalf("日志泄露口令: %s", l)
		}
	}
	if !found {
		t.Fatal("应记录探测失败")
	}

	// dial 失败且从没探通过：不重启
	closed := freeLocalPort(t)
	prov2 := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(closed, "CODE"), nil }}
	ff2 := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s2, _ := newTestSession(t, prov2, ff2)
	s2.Start()
	waitSnap(t, s2, "online", isState(StateOnline))
	time.Sleep(150 * time.Millisecond)
	if ff2.count() != 1 || s2.Snapshot().State != StateOnline {
		t.Fatalf("本机连不上公网端口时不应据此重启: tunnels=%d state=%s", ff2.count(), s2.Snapshot().State)
	}
}

// 本机 TUN 代理(Clash/mihomo 等)会在本地先接住 TCP 再断开 / 不回话：探测落在 greeting 阶段。
// 从没探通过时这和「端口对本机不开放」是同一回事，不能据此重启隧道(否则每 ~40s 断一次)。
func TestSessionProbeGreetingFailureBeforeFirstSuccessDoesNotRestart(t *testing.T) {
	for name, hangup := range map[string]bool{"accept then close": true, "accept then silent": false} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var conns atomic.Int32
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					conns.Add(1)
					if hangup {
						c.Close()
					} else {
						defer c.Close() // 不回任何字节, 等探测超时
					}
				}
			}()
			port := ln.Addr().(*net.TCPAddr).Port
			prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(port, "CODE"), nil }}
			ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
			s, _ := newTestSession(t, prov, ff)
			s.t.ProbeInterval = 30 * time.Millisecond // 让它多探几次 (Start 之前改, 无竞争)
			s.Start()
			waitSnap(t, s, "online", isState(StateOnline))
			waitSnap(t, s, "probed several times", func(Status) bool { return conns.Load() >= 3 })
			if ff.count() != 1 || s.Snapshot().State != StateOnline {
				t.Fatalf("从没探通过时 greeting 失败不应重启隧道: tunnels=%d state=%s", ff.count(), s.Snapshot().State)
			}
			if !strings.Contains(strings.Join(s.Logs(), "\n"), "改以 frp 状态为准") {
				t.Fatal("应记录一次探测不可用")
			}
		})
	}
}

// 休眠唤醒(墙钟跳变 >30s)：不等下一个探测周期，立即做一次端到端探测。
func TestSessionWallClockJumpProbesImmediately(t *testing.T) {
	good := &fakeSocks{method: 0x02, user: "u_t", pass: "pw-secret"}
	port := startFakeSocks(t, good)
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(port, "CODE"), nil }}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, _ := newTestSession(t, prov, ff) // ProbeInterval=1h：除了上线那一次，不会有周期探测
	var offset atomic.Int64
	s.wallNow = func() time.Time { return time.Now().Round(0).Add(time.Duration(offset.Load())) }
	s.Start()
	waitSnap(t, s, "first probe on online", func(st Status) bool { return st.Running && good.conns.Load() == 1 })
	waitSnap(t, s, "probe success logged", func(Status) bool { return strings.Contains(strings.Join(s.Logs(), "\n"), "端到端探测通过") })
	time.Sleep(60 * time.Millisecond)
	if n := good.conns.Load(); n != 1 {
		t.Fatalf("没有跳变时不应额外探测: %d", n)
	}
	offset.Store(int64(time.Hour)) // 电脑"睡"了一小时
	waitSnap(t, s, "probe after wake", func(Status) bool { return good.conns.Load() >= 2 })
	if !strings.Contains(strings.Join(s.Logs(), "\n"), "系统时间跳变") {
		t.Fatal("应记录墙钟跳变")
	}
	if !s.Running() || ff.count() != 1 {
		t.Fatalf("探测通过就保持在线、不重建隧道: running=%v tunnels=%d", s.Running(), ff.count())
	}
}

// 隧道 goroutine 意外退出(比如 frp 内部 panic 被 recover)：当成一次故障，退避后重建。
func TestSessionTunnelExitRestarts(t *testing.T) {
	prov := &fakeProv{fn: func(int, bool) (Lease, error) { return testLease(16001, "CODE"), nil }}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "online", isState(StateOnline))
	first := ff.last()
	first.set(tunnelStatus{Exited: true, RunErr: errors.New("boom")})
	close(first.done)
	waitSnap(t, s, "second tunnel online", func(st Status) bool { return ff.count() >= 2 && st.State == StateOnline })
}

// Rotate(用户点「重新生成」)：运行中也会停掉重来，并带 rotate:true。
func TestSessionUserRotate(t *testing.T) {
	prov := &fakeProv{fn: func(n int, rotate bool) (Lease, error) {
		if rotate {
			return testLease(16008, "CODE-R"), nil
		}
		return testLease(16001, "CODE"), nil
	}}
	ff := &fakeFactory{initial: func(int, FrpcParams) tunnelStatus { return stRunning }}
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	waitSnap(t, s, "online", isState(StateOnline))
	s.Rotate()
	st := waitSnap(t, s, "online rotated", func(st Status) bool { return st.State == StateOnline && st.RemotePort == 16008 })
	if !st.CodeChanged {
		t.Fatal("换端口后 CodeChanged 应为 true")
	}
}

// Stop 在退避等待 / 发码进行中都能及时返回，之后不会再有残留的状态更新。
func TestSessionStopDuringBackoffAndProvision(t *testing.T) {
	block := make(chan struct{})
	prov := &fakeProv{fn: func(n int, _ bool) (Lease, error) {
		<-block
		return Lease{}, errors.New("unreachable")
	}}
	s := NewSession(Options{Provisioner: ProvisionerFunc(func(ctx context.Context, rotate bool) (Lease, error) {
		select {
		case <-ctx.Done():
			return Lease{}, ctx.Err()
		case <-block:
			return prov.Provision(ctx, rotate)
		}
	}), newTunnel: (&fakeFactory{}).new, timing: fastTiming()})
	s.Start()
	waitSnap(t, s, "provisioning", isState(StateProvisioning))
	start := time.Now()
	s.Stop()
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("发码进行中 Stop 应立即返回: %v", time.Since(start))
	}
	time.Sleep(30 * time.Millisecond)
	if st := s.Snapshot(); st.State != StateIdle {
		t.Fatalf("Stop 之后不应再被 actor 改状态: %+v", st)
	}
	close(block)
}

// timing 给测试用：返回 Session 正在使用的时间参数(启动前修改)。
func (s *Session) timing() *timing { return &s.t }
