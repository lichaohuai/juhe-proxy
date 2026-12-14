//go:build loopback

package proxy

// 审查发现的回归锁 (真 frps 0.53.2 子进程, 只连 127.0.0.1): 并发 F1 (停掉的隧道迟到的日志串到下一条隧道)、
// 并发 F2 (Stop 后 SOCKS5 目标连接半开)。
//   JUHE_FRPS_BIN=/path/frps-0.53.2 go test -race -tags loopback -run LoopbackHardening ./internal/proxy/

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// modeRelay: 0 = 转发到 target; 2 = 先扣住 delay 再转发到 alt (模拟丢包链路上迟到的重连登录)。
type modeRelay struct {
	ln     net.Listener
	target string
	alt    string
	delay  time.Duration
	mode   atomic.Int32
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
}

func newModeRelay(t testing.TB, target string) *modeRelay {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &modeRelay{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go r.serve()
	t.Cleanup(func() { ln.Close(); r.dropAll() })
	return r
}

func (r *modeRelay) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

func (r *modeRelay) track(c net.Conn) {
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
}

func (r *modeRelay) serve() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.track(c)
		mode := r.mode.Load()
		go func() {
			target := r.target
			if mode == 2 {
				time.Sleep(r.delay)
				target = r.alt
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				return
			}
			r.track(up)
			go func() { _, _ = io.Copy(up, c); up.Close(); c.Close() }()
			go func() { _, _ = io.Copy(c, up); up.Close(); c.Close() }()
		}()
	}
}

func (r *modeRelay) dropAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		c.Close()
		delete(r.conns, c)
	}
}

// startFrpsToken 另起一个 token 不同的 frps (登录会被它拒: "token in login doesn't match")。
func startFrpsToken(t *testing.T, token string) int {
	t.Helper()
	bin := os.Getenv("JUHE_FRPS_BIN")
	if bin == "" {
		t.Skip("JUHE_FRPS_BIN")
	}
	port := freePort(t)
	cfg := fmt.Sprintf("bindAddr = \"127.0.0.1\"\nbindPort = %d\nproxyBindAddr = \"127.0.0.1\"\nauth.method = \"token\"\nauth.token = \"%s\"\nlog.level = \"warn\"\n", port, token)
	p := filepath.Join(t.TempDir(), "frps-other-token.toml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", p)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	waitFor(t, 5*time.Second, "second frps up", func() bool { return portListening(port) })
	return port
}

type lineSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineSink) add(s string) { l.mu.Lock(); l.lines = append(l.lines, s); l.mu.Unlock() }
func (l *lineSink) grep(sub string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			out = append(out, s)
		}
	}
	return out
}

// 并发 F1: 隧道 A 在线 → 链路断 → A 的重连登录被扣住 3s 后送到一个 token 不同的 frps。A.Stop() 立即返回 (sink 摘掉),
// 隧道 B 直连上线。A 迟到的「token 不对」不能让健康的 B 变成 AuthFailed, 也不能进 B 的日志。
func TestLoopbackHardeningStaleTunnelLogCrossTalk(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	badFrps := startFrpsToken(t, "some-other-token-xyz")
	rl := newModeRelay(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(frps.bindPort)))
	rl.alt = net.JoinHostPort("127.0.0.1", strconv.Itoa(badFrps))
	rl.delay = 3 * time.Second

	var logsB lineSink
	a, err := newFrpTunnel(raceParams(rl.port(), freePort(t)), nil)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "A running", func() bool { return a.Status().running() })
	tagA := a.(*frpTunnel).tag

	rl.mode.Store(2)
	rl.dropAll()
	waitFor(t, 5*time.Second, "A reconnecting", func() bool { return !a.Status().running() })
	time.Sleep(300 * time.Millisecond) // A 的重连登录此刻正卡在 relay 里
	a.Stop()

	b, err := newFrpTunnel(raceParams(frps.bindPort, freePort(t)), logsB.add)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	waitFor(t, 10*time.Second, "B running", func() bool { return b.Status().running() })
	deadline := time.Now().Add(8 * time.Second) // 覆盖 A 迟到的登录 (3s 扣留 + 登录往返)
	for time.Now().Before(deadline) {
		if st := b.Status(); st.AuthFailed || st.LoginErr != "" {
			t.Fatalf("healthy tunnel B picked up stopped tunnel %s's late login: AuthFailed=%v LoginErr=%q", tagA, st.AuthFailed, st.LoginErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := logsB.grep("[" + tagA + "]"); len(got) > 0 {
		t.Fatalf("B's log received %d lines of stopped tunnel %s, e.g. %s", len(got), tagA, got[0])
	}
	if !b.Status().running() {
		t.Fatal("B must still be running")
	}
}

// 并发 F1 (Session 层): 用户 Stop → Start 时, 上一条隧道还在飞的重连登录迟到被拒, 不能把新上线的健康隧道拆掉重发码。
func TestLoopbackHardeningSessionStaleRejectKeepsHealthyTunnel(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	badFrps := startFrpsToken(t, "some-other-token-xyz")
	rl := newModeRelay(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(frps.bindPort)))
	rl.alt = net.JoinHostPort("127.0.0.1", strconv.Itoa(badFrps))
	rl.delay = 3 * time.Second
	var n atomic.Int32
	viaRelay := Lease{Params: raceParams(rl.port(), freePort(t)), Code: "C1", Info: LeaseInfo{Sticky: true}}
	direct := Lease{Params: raceParams(frps.bindPort, freePort(t)), Code: "C1", Info: LeaseInfo{Sticky: true}}
	s, rec := newLoopSession(t, "", newInstallID(), loopTiming())
	s.prov = ProvisionerFunc(func(context.Context, bool) (Lease, error) {
		if n.Add(1) == 1 {
			return viaRelay, nil
		}
		return direct, nil
	})
	s.Start()
	waitSession(t, s, 10*time.Second, "online via relay", isState(StateOnline))
	rl.mode.Store(2)
	rl.dropAll()
	waitSession(t, s, 10*time.Second, "reconnecting", isState(StateReconnecting))
	time.Sleep(300 * time.Millisecond)
	s.Stop()
	s.Start()
	waitSession(t, s, 10*time.Second, "online direct", func(st Status) bool { return st.State == StateOnline && st.RemotePort == direct.Params.RemotePort })
	onlineAt := time.Now()
	time.Sleep(6 * time.Second)
	var after []State
	rec.mu.Lock()
	for _, st := range rec.all {
		if st.Since.After(onlineAt) {
			after = append(after, st.State)
		}
	}
	rec.mu.Unlock()
	if len(after) > 0 || n.Load() > 2 {
		t.Fatalf("healthy online tunnel was torn down by a stale rejection: states=%v provisions=%d\n%s",
			after, n.Load(), strings.Join(s.Logs(), "\n"))
	}
}

// 并发 F2: Session.Stop 后, 经隧道 SOCKS5 CONNECT 出去、目标一直不说话的连接要被完整关掉 (以前: 目标只收到半关,
// go-socks5 handleConnect goroutine + 目标 socket 一直挂着, 直到目标说话/关闭)。
func TestLoopbackHardeningStopClosesSocksTargets(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var amu sync.Mutex
	var accepted []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			amu.Lock()
			accepted = append(accepted, c)
			amu.Unlock()
			go func() { _, _ = io.Copy(io.Discard, c) }() // 读到 EOF, 从不写、从不关
		}
	}()
	lease := Lease{Params: raceParams(frps.bindPort, freePort(t)), Code: "C1"}
	s := NewSession(Options{Provisioner: ProvisionerFunc(func(context.Context, bool) (Lease, error) { return lease, nil }), timing: loopTiming()})
	s.Start()
	waitSession(t, s, 10*time.Second, "online", isState(StateOnline))
	d, err := xproxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", lease.Params.RemotePort),
		&xproxy.Auth{User: lease.Params.Socks5User, Password: lease.Params.Socks5Pass}, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hello"))
	waitFor(t, 3*time.Second, "target accepted", func() bool { amu.Lock(); defer amu.Unlock(); return len(accepted) == 1 })
	s.Stop()

	socksAlive := func() bool {
		var b strings.Builder
		_ = pprof.Lookup("goroutine").WriteTo(&b, 1)
		return strings.Contains(b.String(), "go-socks5.(*Server).handleConnect")
	}
	deadline := time.Now().Add(5 * time.Second)
	for socksAlive() && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if socksAlive() {
		t.Fatal("after Stop, go-socks5 handleConnect is still alive holding the idle target socket")
	}
	// 目标那头: 连接已被完整关闭 (写会很快失败), 而不只是半关
	amu.Lock()
	tc := accepted[0]
	amu.Unlock()
	var werr error
	for i := 0; i < 20 && werr == nil; i++ {
		_, werr = tc.Write([]byte("ping"))
		time.Sleep(50 * time.Millisecond)
	}
	if werr == nil {
		t.Fatal("target socket still fully open after Stop")
	}
}
