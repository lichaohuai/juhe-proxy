package proxy

// 审查发现的回归锁 (客户端, 不需要 frps): 并发 F1 / F2。

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatedier/beego/logs"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	frpplugin "github.com/fatedier/frp/pkg/plugin/client"
)

// 并发 F1: 已停止隧道 (标签 [juhe-901] 已摘掉) 迟到的「服务器拒绝登录」不能落到下一条健康隧道头上;
// 不带标签的包级日志只进日志, 不驱动任何隧道的状态; 自己标签的行照常驱动。
func TestFrpLogDispatchDropsStaleTunnelLines(t *testing.T) {
	hub := &frpLogHub{sinks: map[string]*frpLogSink{}}
	var mu sync.Mutex
	var got []string
	b := &frpTunnel{tag: "juhe-902", logf: func(l string) { mu.Lock(); got = append(got, l); mu.Unlock() }}
	hub.add(&frpLogSink{tag: b.tag, secrets: []string{"sekret-token"}, handle: b.onLog})
	state := func() (string, bool, bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.loginErr, b.authFailed, b.rejectPending
	}
	now := time.Now()

	// 停掉的 juhe-901 的重连登录迟到: 先一条 error 级 [service.go:277], 再 "connect to server error"
	hub.dispatch(now, "[service.go:277] [juhe-901] [a1b2c3] token in login doesn't match token from configuration", logs.LevelError)
	if _, _, rp := state(); rp {
		t.Fatal("stale tunnel's error line armed the healthy tunnel's rejectPending")
	}
	hub.dispatch(now, "[service.go:300] [juhe-901] [a1b2c3] connect to server error: token in login doesn't match token from configuration", logs.LevelWarn)
	if le, af, rp := state(); le != "" || af || rp {
		t.Fatalf("stale tunnel's lines drove the healthy tunnel: loginErr=%q authFailed=%v rejectPending=%v", le, af, rp)
	}
	mu.Lock()
	n := len(got)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("stale tunnel's lines must not even reach another tunnel's log: %d", n)
	}

	// 不带任何标签的包级日志: 进日志 (打码), 不改状态
	hub.dispatch(now, "[service.go:277] some package level error sekret-token", logs.LevelError)
	hub.dispatch(now, "[service.go:300] connect to server error: token in login doesn't match", logs.LevelWarn)
	if le, af, rp := state(); le != "" || af || rp {
		t.Fatalf("untagged lines must not drive tunnel state: loginErr=%q authFailed=%v rejectPending=%v", le, af, rp)
	}
	mu.Lock()
	if len(got) != 2 || strings.Contains(strings.Join(got, "\n"), "sekret-token") {
		t.Fatalf("untagged lines must be logged (redacted): %q", got)
	}
	mu.Unlock()

	// 自己的行照常驱动状态
	hub.dispatch(now, "[service.go:277] [juhe-902] [d4e5f6] plugin rejected the login", logs.LevelError)
	hub.dispatch(now, "[service.go:300] [juhe-902] [d4e5f6] connect to server error: plugin rejected the login", logs.LevelWarn)
	if le, af, _ := state(); !af || le != "plugin rejected the login" {
		t.Fatalf("own rejection not recognised: loginErr=%q authFailed=%v", le, af)
	}
	// 停掉的隧道迟到的「登录成功」也不能清掉这条隧道真实的拒绝
	hub.dispatch(now, "[service.go:289] [juhe-901] [a1b2c3] login to server success, get run id [a1b2c3]", logs.LevelInfo)
	if _, af, _ := state(); !af {
		t.Fatal("a stale tunnel's late login success cleared this tunnel's real AuthFailed")
	}
	hub.dispatch(now, "[service.go:289] [juhe-902] [d4e5f6] login to server success, get run id [d4e5f6]", logs.LevelInfo)
	if le, af, _ := state(); af || le != "" {
		t.Fatalf("own success must clear the error: loginErr=%q authFailed=%v", le, af)
	}
}

// 并发 F2: 隧道停止 (frp 关代理 → 插件 Close) 时, 经 SOCKS5 拨出、还开着的目标连接必须被关掉;
// 上游 socks5 插件 Close() 是空函数, go-socks5 只 CloseWrite 目标然后一直等目标先动作。
func TestSocks5PluginCloseClosesTargetConns(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	p, err := frpplugin.Create(v1.PluginSocks5, &v1.Socks5PluginOptions{Type: v1.PluginSocks5})
	if err != nil {
		t.Fatal(err)
	}
	cli, srv := net.Pipe()
	defer cli.Close()
	handled := make(chan struct{})
	go func() { p.Handle(srv, srv, nil); close(handled) }()

	// SOCKS5: 无认证 → CONNECT 127.0.0.1:port
	cli.SetDeadline(time.Now().Add(5 * time.Second))
	mustIO(t, write(cli, []byte{5, 1, 0}))
	mustIO(t, readN(cli, 2))
	port := ln.Addr().(*net.TCPAddr).Port
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:], uint16(port))
	mustIO(t, write(cli, req))
	mustIO(t, readN(cli, 10))
	var target net.Conn
	select {
	case target = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("target never dialled")
	}
	defer target.Close()
	mustIO(t, write(cli, []byte("hi")))
	mustIO(t, readN(target, 2))

	// 隧道停止: frp 调插件 Close()。客户端这头还开着 (yamux 流此时只是 EOF), 目标也不说话。
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	target.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := target.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("target connection must be closed when the plugin closes, got %v", err)
	}
	select {
	case <-handled:
	case <-time.After(3 * time.Second):
		t.Fatal("socks5 handler goroutine still alive after the plugin closed")
	}
}

func write(c net.Conn, b []byte) error { _, err := c.Write(b); return err }

func readN(c net.Conn, n int) error { _, err := io.ReadFull(c, make([]byte, n)); return err }

func mustIO(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
