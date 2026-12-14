//go:build loopback

// 针对 third_party/frp/client/service.go 补丁的回归测试(见 third_party/frp/PATCHES.md)。
// 直接使用 frp 的 client.Service，不经过 Session，这样测到的就是补丁本身。
//
//	JUHE_FRPS_BIN=... go test -race -tags loopback -run LoopbackFrp -v ./internal/proxy/
package proxy

import (
	"context"
	"math/rand"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatedier/frp/client"
	frpproxy "github.com/fatedier/frp/client/proxy"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/util/xlog"
)

func raceParams(serverPort, remotePort int) FrpcParams {
	return FrpcParams{ServerAddr: "127.0.0.1", ServerPort: serverPort, Token: loopbackToken,
		RemotePort: remotePort, Socks5User: "u_race", Socks5Pass: "p_race_secret"}
}

func newRawService(t *testing.T, p FrpcParams, cc func(context.Context, *v1.ClientCommonConfig) client.Connector) (*client.Service, string) {
	t.Helper()
	common, pxy, err := buildFrpConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	installFrpLogger()
	svc, err := client.NewService(client.ServiceOptions{
		Common: common, ProxyCfgs: []v1.ProxyConfigurer{pxy}, ConnectorCreator: cc,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, pxy.GetBaseConfig().Name
}

func proxyRunning(svc *client.Service, name string) bool {
	ws, err := svc.GetProxyStatus(name)
	return err == nil && ws.Phase == frpproxy.ProxyPhaseRunning
}

// 反复在"首次登录中 / 断线重连中 / 刚上线"这几个时刻停止 Service。
// 未打补丁时 -race 会报 keepControllerWorking 无锁读 svr.ctl 与 stop() 写 svr.ctl 的数据竞争，
// 窗口撞上时还会在 frp 内部 goroutine 里空指针 panic(recover 兜不住，整个进程退出)。
func TestLoopbackFrpStopDuringLoginAndReconnect(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	rl := newRelay(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(frps.bindPort)))
	rnd := rand.New(rand.NewSource(1))

	const rounds = 45
	for i := 0; i < rounds; i++ {
		p := raceParams(rl.port(), freePort(t))
		svc, name := newRawService(t, p, nil)
		ctx, cancel := context.WithCancel(xlog.NewContext(context.Background(), xlog.New().AppendPrefix("race")))
		done := make(chan struct{})
		go func() { defer close(done); _ = svc.Run(ctx) }()

		switch i % 3 {
		case 0: // 首次登录进行中
			time.Sleep(time.Duration(rnd.Intn(25)) * time.Millisecond)
		case 1: // 上线后掐断连接，在重连登录的窗口里停止
			waitFor(t, 10*time.Second, "proxy running", func() bool { return proxyRunning(svc, name) })
			rl.dropAll()
			time.Sleep(time.Duration(rnd.Intn(40)) * time.Millisecond)
		case 2: // 刚上线立刻停止
			waitFor(t, 10*time.Second, "proxy running", func() bool { return proxyRunning(svc, name) })
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("round %d: Run did not return within 5s after cancel", i)
		}
	}
}

// gatedConnector 让第 2 个及以后的 Connector 的第一次 Connect(也就是重连时 login 用的那次)
// 卡住，直到测试放行。用它把"重连登录在 Stop 之后才完成"这个窄窗口变成必现。
type gatedConnector struct {
	client.Connector
	gate  <-chan struct{}
	block bool
	once  sync.Once
}

func (c *gatedConnector) Connect() (net.Conn, error) {
	if c.block {
		c.once.Do(func() { <-c.gate })
	}
	return c.Connector.Connect()
}

// 重连登录在 Service 停止之后才成功：未打补丁时新 Control 会被写进已停止的 Service，
// 没有任何人再关闭它——代理在 frps 上重新注册、公网端口一直开着(僵尸隧道)，
// 而调用方以为已经停了。补丁后这个迟到的 Control 会被立即关闭。
func TestLoopbackFrpNoZombieControlAfterStop(t *testing.T) {
	frps := startFrps(t, frpsOpts{})
	rl := newRelay(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(frps.bindPort)))

	gate := make(chan struct{})
	var created, gated atomic.Int32
	cc := func(ctx context.Context, cfg *v1.ClientCommonConfig) client.Connector {
		n := created.Add(1)
		if n >= 2 {
			gated.Add(1)
		}
		return &gatedConnector{Connector: client.NewConnector(ctx, cfg), gate: gate, block: n >= 2}
	}
	p := raceParams(rl.port(), freePort(t))
	svc, name := newRawService(t, p, cc)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = svc.Run(ctx) }()

	waitFor(t, 10*time.Second, "proxy running", func() bool { return proxyRunning(svc, name) })
	if !portListening(p.RemotePort) {
		t.Fatal("remote port should be listening while online")
	}
	rl.dropAll() // 控制连接断开 → keepControllerWorking 开始重连，卡在 gate
	waitFor(t, 10*time.Second, "reconnect login blocked at gate", func() bool { return gated.Load() >= 1 })
	waitFor(t, 5*time.Second, "old registration released", func() bool { return !portListening(p.RemotePort) })

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	close(gate) // Service 已经停了，放行那次迟到的登录

	// 给迟到的登录足够时间完成注册(未打补丁时约几十毫秒端口就会重新打开)。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if portListening(p.RemotePort) {
			t.Fatalf("zombie: remote port %d is listening again after the Service was stopped", p.RemotePort)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
