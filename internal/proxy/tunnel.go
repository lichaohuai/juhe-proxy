package proxy

// tunnel.go —— 进程内 frp 客户端(一条隧道 = 一个 frp client.Service)。
//
// 不再释放 / 拉起外部 frpc 可执行文件，而是直接把 frp v0.53.2 的 client.Service 跑在本进程的
// goroutine 里：没有落盘的 exe、没有写着 token 的临时 toml，也就没有"杀软拒绝执行 frpc.exe"
// 这一整类问题。frp 源码在 third_party/frp(打过竞态补丁，见其 PATCHES.md)。
//
// 这一层只负责"按参数跑起来 / 报告 frp 自己的状态 / 停掉"，重试、换端口、健康探测等策略都在 Session。

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatedier/beego/logs"
	"github.com/fatedier/frp/client"
	frpproxy "github.com/fatedier/frp/client/proxy"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/util/xlog"
)

const (
	// leaseMetaKey 是 frp 代理 metadatas 里放租约令牌的键，frps 的 NewProxy 插件用它校验端口归属。
	leaseMetaKey = "lease"
	// tcpMuxKeepalive：tcpMux 模式下 frp 不做应用层心跳超时，断网(静默丢包)全靠 yamux keepalive 发现。
	// 默认 60s(实测约 70s 才发现)，调到 15s 后约 25s 就能发现，只影响客户端，不需要改 frps。
	tcpMuxKeepalive = 15
	// tunnelStopWait 是 Stop 等待 frp 优雅关闭的上限。
	tunnelStopWait = 3 * time.Second
)

// proxyName 与旧版 toml 模板以及线上老客户端保持一致。frps 的代理名是全局的。
func proxyName(remotePort int) string { return fmt.Sprintf("wxbot-socks5-%d", remotePort) }

// ctlState 描述 frp 控制连接的状态(frp 没有直接的 API，只能从 GetProxyStatus 的错误里推断)。
type ctlState int

const (
	ctlNone ctlState = iota // 还没登录成功过(首登重试中)或已停止："control is not running"
	ctlLost                 // 登录过但控制连接已断，frp 正在重连："proxy [..] is not found"
	ctlUp                   // 控制连接在，Phase 有效
)

// tunnelStatus 是某一时刻 frp 客户端的状态快照。
type tunnelStatus struct {
	Ctl        ctlState
	Phase      string // frp 代理阶段(new / wait start / start error / running / closed)，Ctl!=ctlUp 时为空
	ProxyErr   string // Phase==start error 时 frps 给的原因，如 "port already used"
	LoginErr   string // 最近一次登录失败原因；登录成功后清空
	AuthFailed bool   // LoginErr 是服务端明确拒绝登录(token 不对 / 插件拒绝)，不是网络问题
	Exited     bool   // Run 已返回(只有 Stop 或 panic 会导致)
	RunErr     error  // Run 非正常返回的原因
}

func (s tunnelStatus) running() bool { return s.Ctl == ctlUp && s.Phase == frpproxy.ProxyPhaseRunning }

// tunnel 抽象出来是为了让 Session 的状态机可以用假隧道做快速单元测试；生产实现是 frpTunnel。
type tunnel interface {
	Status() tunnelStatus
	Done() <-chan struct{}
	Stop()
}

// tunnelFactory 按参数起一条隧道。logf 收到的每行日志都已打码。
type tunnelFactory func(p FrpcParams, logf func(string)) (tunnel, error)

// buildFrpConfig 等价于旧版 frpcConfigTemplate(TOML)，直接构造 frp v1 配置结构体，
// 并按 frpc 命令行的顺序先 Complete 填默认值再校验。
func buildFrpConfig(p FrpcParams) (*v1.ClientCommonConfig, *v1.TCPProxyConfig, error) {
	if p.ServerAddr == "" || p.ServerPort <= 0 || p.ServerPort > 65535 || p.RemotePort <= 0 || p.RemotePort > 65535 {
		return nil, nil, errors.New("frp 参数不完整(serverAddr/serverPort/remotePort)")
	}
	loginFailExit := false
	common := &v1.ClientCommonConfig{
		ServerAddr:    p.ServerAddr,
		ServerPort:    p.ServerPort,
		LoginFailExit: &loginFailExit, // nil 等于 true：首登失败 Run 就返回。我们要一直重试
	}
	common.Auth.Method = v1.AuthMethodToken
	common.Auth.Token = p.Token
	common.Transport.TCPMuxKeepaliveInterval = tcpMuxKeepalive
	common.WebServer.Port = 0 // 不开 frpc 管理 HTTP 接口

	pxy := &v1.TCPProxyConfig{ // 必须是指针：frp 按 reflect.TypeOf(*TCPProxyConfig) 查代理工厂
		ProxyBaseConfig: v1.ProxyBaseConfig{
			Name: proxyName(p.RemotePort),
			Type: string(v1.ProxyTypeTCP),
			ProxyBackend: v1.ProxyBackend{
				Plugin: v1.TypedClientPluginOptions{
					Type: v1.PluginSocks5,
					// 必须是指针：socks5 插件内部做 options.(*v1.Socks5PluginOptions) 断言
					ClientPluginOptions: &v1.Socks5PluginOptions{
						Type:     v1.PluginSocks5,
						Username: p.Socks5User,
						Password: p.Socks5Pass,
					},
				},
			},
		},
		RemotePort: p.RemotePort,
	}
	if p.LeaseToken != "" {
		pxy.Metadatas = map[string]string{leaseMetaKey: p.LeaseToken}
	}

	common.Complete()
	pxy.Complete(common.User) // NewService 只补全 common，不补全代理；不调用会校验失败
	if _, err := validation.ValidateAllClientConfig(common, []v1.ProxyConfigurer{pxy}, nil); err != nil {
		return nil, nil, fmt.Errorf("frp 配置无效: %w", err)
	}
	return common, pxy, nil
}

var tunnelSeq atomic.Uint64

// frpTunnel 是跑在本进程里的一个 frp 客户端。
type frpTunnel struct {
	svc    *client.Service
	name   string
	tag    string
	cancel context.CancelFunc
	done   chan struct{}
	logf   func(string)

	mu            sync.Mutex
	runErr        error
	loginErr      string
	authFailed    bool
	rejectPending bool
	stopOnce      sync.Once
}

// newFrpTunnel 构造配置、创建 frp Service 并在 goroutine 里 Run。不做任何网络等待，立即返回。
// 停止只通过取消 ctx(在 Run 给 cancel 赋值之前调用 svc.Close 会空指针)。
func newFrpTunnel(p FrpcParams, logf func(string)) (tunnel, error) {
	common, pxy, err := buildFrpConfig(p)
	if err != nil {
		return nil, err
	}
	installFrpLogger()

	svc, err := client.NewService(client.ServiceOptions{
		Common:    common,
		ProxyCfgs: []v1.ProxyConfigurer{pxy},
	})
	if err != nil {
		return nil, fmt.Errorf("创建 frp 客户端失败: %w", err)
	}
	if logf == nil {
		logf = func(string) {}
	}
	t := &frpTunnel{
		svc:  svc,
		name: pxy.GetBaseConfig().Name,
		tag:  fmt.Sprintf("juhe-%d", tunnelSeq.Add(1)),
		done: make(chan struct{}),
		logf: logf,
	}
	frpLogs.add(&frpLogSink{
		tag:     t.tag,
		secrets: []string{p.Token, p.Socks5Pass, p.LeaseToken},
		handle:  t.onLog,
	})

	// 每条隧道一个 xlog 前缀，frp 日志里带上它，日志中心据此把行分给对应隧道。
	ctx, cancel := context.WithCancel(xlog.NewContext(context.Background(), xlog.New().AppendPrefix(t.tag)))
	t.cancel = cancel
	go func() {
		defer close(t.done)
		defer func() {
			// 只能兜住 Run 所在 goroutine 的 panic；frp 内部其他 goroutine 的 panic 兜不住，
			// 所以已知的竞态直接在 third_party/frp 里修掉了。
			if r := recover(); r != nil {
				t.setRunErr(fmt.Errorf("frp 客户端异常退出: %v", r))
			}
		}()
		err := svc.Run(ctx)
		if ctx.Err() == nil {
			// LoginFailExit=false 时 Run 只会因为 ctx 取消而返回，走到这里说明出了意外。
			if err == nil {
				err = errors.New("frp 客户端意外退出")
			}
			t.setRunErr(err)
		}
	}()
	return t, nil
}

func (t *frpTunnel) setRunErr(err error) {
	t.mu.Lock()
	if t.runErr == nil {
		t.runErr = err
	}
	t.mu.Unlock()
}

// onLog 由 frp 日志 adapter 同步调用(frp 的 goroutine 里)：只做字符串判断 + 短暂加锁。
// broadcast=true(没有隧道标签的 frp 包级日志)只记日志：登录状态只认带自己标签的行。
func (t *frpTunnel) onLog(line string, level int, broadcast bool) {
	t.logf(line)
	if broadcast {
		return
	}
	switch {
	case strings.Contains(line, "try to connect to server"):
		t.mu.Lock()
		t.rejectPending = false
		t.mu.Unlock()
	case level <= logs.LevelError && strings.Contains(line, "[service.go:") && !strings.Contains(line, "NewControl error"):
		// login() 收到 frps 的 LoginResp.Error 时先打一条 error 级日志，紧接着才是
		// "connect to server error: <同样的原因>"。网络错误不会有这条 error 日志，
		// 以此区分"服务端明确拒绝登录"和"连不上"，不依赖具体报错文字(插件拒绝的原因是自定义的)。
		t.mu.Lock()
		t.rejectPending = true
		t.mu.Unlock()
	case strings.Contains(line, "login to server success"):
		t.mu.Lock()
		t.loginErr, t.authFailed, t.rejectPending = "", false, false
		t.mu.Unlock()
	default:
		const marker = "connect to server error: "
		if i := strings.Index(line, marker); i >= 0 {
			reason := strings.TrimSpace(line[i+len(marker):])
			t.mu.Lock()
			t.loginErr = reason
			t.authFailed = t.rejectPending || isLoginRejected(reason)
			t.rejectPending = false
			t.mu.Unlock()
		}
	}
}

// isLoginRejected 兜底识别 frps 0.53.x 拒绝登录的原文(detailedErrorsToClient 开/关两种)。
func isLoginRejected(reason string) bool {
	r := strings.ToLower(reason)
	for _, kw := range []string{
		"token in login doesn't match", // pkg/auth/token.go
		"register control error",       // detailedErrorsToClient=false 时的笼统说法
		"authorization failed",
	} {
		if strings.Contains(r, kw) {
			return true
		}
	}
	return false
}

func (t *frpTunnel) Status() tunnelStatus {
	var st tunnelStatus
	t.mu.Lock()
	st.LoginErr, st.AuthFailed, st.RunErr = t.loginErr, t.authFailed, t.runErr
	t.mu.Unlock()
	select {
	case <-t.done:
		st.Exited = true
		return st
	default:
	}
	ws, err := t.svc.GetProxyStatus(t.name)
	switch {
	case err != nil && strings.Contains(err.Error(), "control is not running"):
		st.Ctl = ctlNone
	case err != nil || ws == nil:
		st.Ctl = ctlLost
	default:
		st.Ctl = ctlUp
		st.Phase = ws.Phase
		st.ProxyErr = ws.Err
	}
	return st
}

func (t *frpTunnel) Done() <-chan struct{} { return t.done }

// Stop 取消 ctx 让 frp 优雅关闭(frps 会立即释放端口)，最多等 tunnelStopWait。幂等。
func (t *frpTunnel) Stop() {
	t.stopOnce.Do(func() {
		t.cancel()
		select {
		case <-t.done:
		case <-time.After(tunnelStopWait):
		}
		frpLogs.remove(t.tag)
	})
}
