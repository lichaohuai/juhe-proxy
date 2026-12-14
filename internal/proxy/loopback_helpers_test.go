//go:build loopback

// 回环测试公共设施(只连 127.0.0.1，不碰任何真实服务器)：
//   - frps 以子进程方式运行(JUHE_FRPS_BIN 指定 0.53.2 二进制)，可杀掉 / 在同一端口重启；
//   - 可选的 frps NewProxy HTTP 插件，记录并校验代理 metadatas["lease"]；
//   - 可随时掐断所有连接的 TCP 中继，模拟断网后 frp 重连；
//   - 经 SOCKS5 访问本机 httptest 的 HTTP 客户端。
//
// 运行：JUHE_FRPS_BIN=/abs/path/to/frps-0.53.2 go test -race -tags loopback ./internal/proxy/
// (必须是绝对路径：go test 以包目录为工作目录运行测试二进制。)
//
// 用子进程而不是进程内 frp server 包：进程内 frps 的 Close 与客户端重连存在上游竞态(会 panic 带崩测试)。
package proxy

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
	"sync"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"
)

const loopbackToken = "loopback-test-token-5f1c"

func freePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// testFrps 是一个子进程 frps。
type testFrps struct {
	t        testing.TB
	bin      string
	bindPort int
	cfgPath  string
	mu       sync.Mutex
	cmd      *exec.Cmd
}

type frpsOpts struct {
	pluginAddr string // 非空则配置 NewProxy 插件
}

func startFrps(t testing.TB, o frpsOpts) *testFrps {
	t.Helper()
	bin := os.Getenv("JUHE_FRPS_BIN")
	if bin == "" {
		t.Skip("set JUHE_FRPS_BIN to a local frps 0.53.2 binary")
	}
	f := &testFrps{t: t, bin: bin, bindPort: freePort(t)}
	cfg := fmt.Sprintf("bindAddr = \"127.0.0.1\"\nbindPort = %d\nproxyBindAddr = \"127.0.0.1\"\n"+
		"auth.method = \"token\"\nauth.token = \"%s\"\nlog.to = \"console\"\nlog.level = \"warn\"\n",
		f.bindPort, loopbackToken)
	if o.pluginAddr != "" {
		cfg += fmt.Sprintf("\n[[httpPlugins]]\nname = \"lease\"\naddr = \"%s\"\npath = \"/frps/handler\"\nops = [\"NewProxy\"]\n", o.pluginAddr)
	}
	f.cfgPath = filepath.Join(t.TempDir(), "frps.toml")
	if err := os.WriteFile(f.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	f.start()
	t.Cleanup(f.stop)
	return f
}

func (f *testFrps) start() {
	f.t.Helper()
	cmd := exec.Command(f.bin, "-c", f.cfgPath)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		f.t.Fatalf("frps: %v", err)
	}
	f.mu.Lock()
	f.cmd = cmd
	f.mu.Unlock()
	for i := 0; i < 100; i++ {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", f.bindPort), 100*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.t.Fatal("frps did not start listening")
}

func (f *testFrps) stop() {
	f.mu.Lock()
	cmd := f.cmd
	f.cmd = nil
	f.mu.Unlock()
	if cmd != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

// leasePlugin 模拟 provisiond 的 frps NewProxy 插件：记录每次注册带的 metadatas["lease"]，
// 并按 expect(端口→令牌)校验，不匹配就拒绝注册。
type leasePlugin struct {
	srv    *httptest.Server
	mu     sync.Mutex
	seen   []string       // 收到的 lease 元数据(按顺序)
	expect map[int]string // remote_port → 令牌；没有登记的端口放行
}

func newLeasePlugin(t testing.TB) *leasePlugin {
	p := &leasePlugin{expect: map[int]string{}}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Op      string `json:"op"`
			Content struct {
				ProxyName  string            `json:"proxy_name"`
				RemotePort int               `json:"remote_port"`
				Metas      map[string]string `json:"metas"`
			} `json:"content"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		got := req.Content.Metas[leaseMetaKey]
		p.mu.Lock()
		p.seen = append(p.seen, got)
		want, ok := p.expect[req.Content.RemotePort]
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if ok && want != got {
			_ = json.NewEncoder(w).Encode(map[string]any{"reject": true, "reject_reason": "lease token mismatch"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"reject": false, "unchange": true})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *leasePlugin) addr() string { return p.srv.Listener.Addr().String() }

func (p *leasePlugin) setExpect(port int, token string) {
	p.mu.Lock()
	p.expect[port] = token
	p.mu.Unlock()
}

func (p *leasePlugin) seenLeases() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

// relay 是一个可以随时掐断全部连接的 TCP 中继(客户端 → relay → frps)。
type relay struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
}

func newRelay(t testing.TB, target string) *relay {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go r.serve()
	t.Cleanup(func() { ln.Close(); r.dropAll() })
	return r
}

func (r *relay) port() int { return r.ln.Addr().(*net.TCPAddr).Port }

func (r *relay) serve() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		up, err := net.Dial("tcp", r.target)
		if err != nil {
			c.Close()
			continue
		}
		r.mu.Lock()
		r.conns[c], r.conns[up] = struct{}{}, struct{}{}
		r.mu.Unlock()
		go func() { _, _ = io.Copy(up, c); up.Close(); c.Close() }()
		go func() { _, _ = io.Copy(c, up); up.Close(); c.Close() }()
	}
}

// dropAll 掐断当前所有连接(新连接照常转发)，效果等同于网络闪断。
func (r *relay) dropAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		c.Close()
		delete(r.conns, c)
	}
}

func newOrigin(t testing.TB) *httptest.Server {
	o := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello-through-frp")
	}))
	t.Cleanup(o.Close)
	return o
}

// socksGet 经 127.0.0.1:remotePort 上的 SOCKS5(带账号密码)访问 url。
func socksGet(remotePort int, user, pass, url string) (string, error) {
	d, err := xproxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort),
		&xproxy.Auth{User: user, Password: pass}, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		return "", err
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.Dial(network, addr)
		},
		DisableKeepAlives: true,
	}}
	resp, err := c.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// portListening 判断 127.0.0.1:port 上是否有人在监听。
func portListening(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func waitFor(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout after %v waiting for: %s", timeout, what)
}
