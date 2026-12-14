package proxy

// session.go —— 隧道守护(supervisor)。
//
// 一个 Session = 一个 actor goroutine 串行驱动的状态机：
//
//	idle ─Start─▶ provisioning ─▶ connecting ─▶ online ⇄ reconnecting
//	                  │                │                      │
//	                  └──── error(授权/配置/线路被占，需要用户处理) ◀┘
//
// 设计要点(用户定调)：
//   - 网络断了 / 发码服务器连不上：后台带退避(1,2,4,8,16,30,60s 封顶，±20% 抖动)永远重试，不进 error；
//     只有重试也修不好的(授权 403 / 配置缺失 / 换过端口仍被占)才停下来进 error 等用户。
//   - running 永远等于 state==online，读的时候现算，绝不缓存成一个"粘住"的布尔值
//     (旧版 frpc 进程死了界面还显示"已连接"就是这么来的)。
//   - 线路参数(端口/账号/代码)只在内存里保留上一次的，发码服务器宕机时照样能用它把隧道拉起来；
//     只有登录被拒(token 变了)或端口长期被占才重新发码。
//   - 上线后每 1s 读一次 frp 状态(掉线 3s 去抖)，每 30s 从外面走一遍 SOCKS5 认证做端到端探测；
//     检测到休眠唤醒(墙钟跳变 >30s)立即探测。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	frpproxy "github.com/fatedier/frp/client/proxy"
)

// State 是隧道状态。
type State string

const (
	StateIdle         State = "idle"         // 未启动 / 已被用户停止
	StateProvisioning State = "provisioning" // 正在向发码后端申请线路
	StateConnecting   State = "connecting"   // frp 已启动，等待代理注册成功
	StateOnline       State = "online"       // 代理在 frps 上运行中(且端到端探测未失败)
	StateReconnecting State = "reconnecting" // 掉线 / 连不上，正在自动重试(含退避等待)
	StateError        State = "error"        // 需要用户处理，不再自动重试
)

// ErrKind 是错误 / 提示的类别，界面据此决定按钮和文案。
type ErrKind string

const (
	ErrKindNone     ErrKind = ""
	ErrKindConfig   ErrKind = "config"   // 客户端没配后端地址等
	ErrKindLicense  ErrKind = "license"  // 授权码无效 / 后端拒绝分配
	ErrKindConflict ErrKind = "conflict" // 端口被别的连接占着
	ErrKindAuth     ErrKind = "auth"     // frps 拒绝登录(token 不对)
	ErrKindNetwork  ErrKind = "network"  // 网络 / 服务器暂时不可达，自动重试
	// ErrKindRejected 只出现在 ProvisionError 里：后端返回 ok:false(非 401/403)。
	// Session 会把它解释成"换端口被拒"或 license 类错误，不会出现在 Status 里。
	ErrKindRejected ErrKind = "rejected"
)

// 提示级别。
const (
	HintInfo  = "info"
	HintWarn  = "warn"
	HintError = "error"
)

// Status 是 Session 的状态快照(可直接序列化给前端)。
type Status struct {
	State          State     `json:"state"`
	Running        bool      `json:"running"` // 恒等于 State==online，Snapshot 时现算
	Title          string    `json:"title"`
	Hint           string    `json:"hint"` // 可能多行
	HintLevel      string    `json:"hintLevel"`
	ErrKind        ErrKind   `json:"errKind"`
	Code           string    `json:"code"`        // 给 wxbot 粘贴的代码(掉线期间保持不变)
	CodeChanged    bool      `json:"codeChanged"` // 本次运行中代码变过(换了端口)，需要重新粘贴
	Since          time.Time `json:"since"`       // 进入当前状态的时间
	LastOnlineAt   time.Time `json:"lastOnlineAt"`
	NextRetryAt    time.Time `json:"nextRetryAt"` // 退避等待中下一次重试的时间，零值 = 没在等
	Attempt        int       `json:"attempt"`     // 连续重试次数(在线满 2 分钟清零)
	Disconnects    int       `json:"disconnects"` // 本次运行累计掉线次数
	ServerAddr     string    `json:"serverAddr"`
	RemotePort     int       `json:"remotePort"`
	LeaseSticky    bool      `json:"leaseSticky"` // 后端给的是按本机固定的租约
	InstallIDShort string    `json:"installIdShort"`
	LastError      string    `json:"lastError"` // 最近一次技术性错误原文(已打码)，诊断用
}

// Transition 是一次状态变化记录(诊断信息用)。
type Transition struct {
	At      time.Time `json:"at"`
	From    State     `json:"from"`
	To      State     `json:"to"`
	ErrKind ErrKind   `json:"errKind"`
	Title   string    `json:"title"`
}

// Provisioner 负责换取线路参数。rotate=true 表示请求换端口(当前端口确实被占时)。
type Provisioner interface {
	Provision(ctx context.Context, rotate bool) (Lease, error)
}

// ProvisionerFunc 让普通函数实现 Provisioner。
type ProvisionerFunc func(ctx context.Context, rotate bool) (Lease, error)

func (f ProvisionerFunc) Provision(ctx context.Context, rotate bool) (Lease, error) {
	return f(ctx, rotate)
}

// Options 是 NewSession 的参数。
type Options struct {
	APIURL         string // 发码后端地址；Provisioner 为空时必填
	License        string
	InstallID      string // 32 位 hex，见 LoadInstallID
	LegacyClientID string // 老的主机名哈希，仅供后端排查；空则自动计算
	ClientVersion  string
	HTTPClient     *http.Client // 可选，默认 12s 超时

	// Provisioner 非空时替代 HTTP 发码(测试 / 固定参数)。
	Provisioner Provisioner

	// OnChange 在每次状态变化后调用(串行、按顺序，参数是调用时刻的最新快照)。
	// 在 actor goroutine 里同步执行：要快，且不能在里面调用 Start / Stop / Rotate。
	OnChange func(Status)

	// 以下仅供包内测试注入。
	newTunnel tunnelFactory
	timing    *timing
}

// timing 汇总所有时间参数，测试可以整体缩短。
type timing struct {
	Poll             time.Duration // 读 frp 状态的间隔
	Debounce         time.Duration // 在线时状态异常持续多久才算掉线
	ProbeInterval    time.Duration // 端到端探测间隔
	ProbeRetry       time.Duration // 探测失败后多快复测
	ProbeTimeout     time.Duration
	ProbeFailLimit   int
	ConnectTimeout   time.Duration // 新起的 frp 多久还没上线就重启它
	ReconnectTimeout time.Duration // 在线后掉线，给 frp 自己重连的时间
	ConflictWait     time.Duration // 端口被占(旧连接未过期)时最多等多久再换端口
	AttemptReset     time.Duration // 在线多久后重试计数清零
	WallJump         time.Duration // 墙钟跳变超过它视为休眠唤醒
	StopWait         time.Duration
	Backoff          []time.Duration
	Jitter           float64
}

func defaultTiming() timing {
	return timing{
		Poll:             time.Second,
		Debounce:         3 * time.Second,
		ProbeInterval:    30 * time.Second,
		ProbeRetry:       5 * time.Second,
		ProbeTimeout:     10 * time.Second,
		ProbeFailLimit:   2,
		ConnectTimeout:   20 * time.Second,
		ReconnectTimeout: 90 * time.Second,
		// frps 在 tcpMux 下约 70s 才清掉静默断开的旧会话，frp 每 30s 重试一次注册：70+30+余量。
		ConflictWait: 150 * time.Second,
		AttemptReset: 2 * time.Minute,
		WallJump:     30 * time.Second,
		StopWait:     3 * time.Second,
		Backoff:      defaultBackoff,
		Jitter:       backoffJitter,
	}
}

const (
	sessionLogLines = 300
	historyMax      = 50
)

// Session 是隧道守护。零值不可用，用 NewSession 创建。所有方法并发安全。
type Session struct {
	opts      Options
	t         timing
	prov      Provisioner
	newTunnel tunnelFactory
	wallNow   func() time.Time // 墙钟(去掉单调读数)，用来发现休眠唤醒；测试可替换
	logs      *logRing

	ctlMu  sync.Mutex // 串行化 Start / Stop / Rotate
	cancel context.CancelFunc
	done   chan struct{}

	mu          sync.Mutex
	st          Status
	history     []Transition
	cachedLease *Lease // 上一次成功发码的结果，只在内存里
	firstCode   string // 本次运行第一次拿到的代码，用来判断代码是否变过

	notifyMu sync.Mutex
}

// NewSession 创建一个处于 idle 的 Session(不做任何网络操作)。
func NewSession(opts Options) *Session {
	t := defaultTiming()
	if opts.timing != nil {
		t = *opts.timing
	}
	if opts.LegacyClientID == "" {
		opts.LegacyClientID = LegacyClientID()
	}
	s := &Session{
		opts:      opts,
		t:         t,
		prov:      opts.Provisioner,
		newTunnel: opts.newTunnel,
		wallNow:   func() time.Time { return time.Now().Round(0) }, // Round(0) 去掉单调时钟读数，只比较墙钟
		logs:      newLogRing(sessionLogLines),
	}
	if s.newTunnel == nil {
		s.newTunnel = newFrpTunnel
	}
	if s.prov == nil && strings.TrimSpace(opts.APIURL) != "" {
		s.prov = &httpProvisioner{
			apiURL: opts.APIURL,
			hc:     opts.HTTPClient,
			req: ProvisionRequest{
				License:       opts.License,
				Client:        opts.LegacyClientID,
				InstallID:     opts.InstallID,
				ClientVersion: opts.ClientVersion,
				OS:            runtime.GOOS,
				Arch:          runtime.GOARCH,
			},
		}
	}
	s.st = Status{
		State:          StateIdle,
		Title:          "未启动",
		Hint:           "点击「启动代理」后，本机网络将作为 wxbot 的登录出口。",
		HintLevel:      HintInfo,
		Since:          time.Now(),
		InstallIDShort: shortID(opts.InstallID),
	}
	return s
}

type httpProvisioner struct {
	apiURL string
	hc     *http.Client
	req    ProvisionRequest
}

func (p *httpProvisioner) Provision(ctx context.Context, rotate bool) (Lease, error) {
	req := p.req
	req.Rotate = rotate
	return ProvisionLease(ctx, p.hc, p.apiURL, req)
}

// Start 启动守护(非阻塞，立即返回)。已在运行时什么也不做；处于 error / idle 时重新开始。
func (s *Session) Start() { s.start(false) }

// Retry 等同于 Start，给 error 状态下的「重试」按钮用。
func (s *Session) Retry() { s.start(false) }

// Rotate 让后端给这台电脑换一个端口(账号密码不变，代码会变)，给「重新生成」按钮用。
// 后端只在当前端口确实被占时才会换；正在运行时会先停掉再按 rotate 重新开始。
func (s *Session) Rotate() { s.start(true) }

func (s *Session) start(rotate bool) {
	s.ctlMu.Lock()
	defer s.ctlMu.Unlock()
	if s.done != nil {
		select {
		case <-s.done: // 上一个 actor 已退出(error 状态)，可以重新开始
			s.cancel()
		default:
			if !rotate {
				return
			}
			s.stopLocked()
		}
	}
	if s.prov == nil {
		s.apply(nil, func(st *Status) {
			s.setError(st, ErrKindConfig, "未配置", "客户端未配置后端地址(apiURL)，请联系提供方。")
		})
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	s.logEvent("启动守护(rotate=%v)", rotate)
	go s.run(ctx, done, rotate)
}

// Stop 停止守护和隧道，回到 idle。最多阻塞约 3s；frps 会立即释放端口。
func (s *Session) Stop() {
	s.ctlMu.Lock()
	defer s.ctlMu.Unlock()
	s.stopLocked()
	s.logEvent("已停止")
	s.apply(nil, func(st *Status) {
		st.State = StateIdle
		st.Title = "未启动"
		st.Hint = "已停止。点击「启动代理」重新连接。"
		st.HintLevel = HintInfo
		st.ErrKind = ErrKindNone
		st.NextRetryAt = time.Time{}
		st.Attempt = 0
	})
}

func (s *Session) stopLocked() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	select {
	case <-s.done:
	case <-time.After(s.t.StopWait):
		s.logEvent("停止超时(%s)，frp 会在后台自行收尾", s.t.StopWait)
	}
	s.cancel, s.done = nil, nil
}

// Snapshot 返回当前状态。Running 在这里由 State 现算。
func (s *Session) Snapshot() Status {
	s.mu.Lock()
	st := s.st
	s.mu.Unlock()
	st.Running = st.State == StateOnline
	return st
}

// Running 等价于 Snapshot().Running。
func (s *Session) Running() bool { return s.Snapshot().Running }

// Code 返回当前代码(可能为空)。
func (s *Session) Code() string { return s.Snapshot().Code }

// Logs 返回最近的日志(frp 日志 + 状态变化，已打码)。
func (s *Session) Logs() []string { return s.logs.lines() }

// History 返回最近 50 次状态变化。
func (s *Session) History() []Transition {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Transition(nil), s.history...)
}

// apply 在锁内修改状态。ctx 非空且已取消(Stop 之后还没退出的 actor)时丢弃修改。
// 状态有变化则记录历史并通知 OnChange。
func (s *Session) apply(ctx context.Context, fn func(st *Status)) {
	s.mu.Lock()
	if ctx != nil && ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	prev := s.st
	fn(&s.st)
	if s.st.State != prev.State {
		s.st.Since = time.Now()
	}
	if s.st.State != prev.State || s.st.ErrKind != prev.ErrKind || s.st.Title != prev.Title {
		s.history = append(s.history, Transition{At: time.Now(), From: prev.State, To: s.st.State,
			ErrKind: s.st.ErrKind, Title: s.st.Title})
		if len(s.history) > historyMax {
			s.history = append([]Transition(nil), s.history[len(s.history)-historyMax:]...)
		}
		s.logs.add(fmt.Sprintf("%s [juhe] 状态 %s → %s(%s) %s", time.Now().Format("01-02 15:04:05"),
			prev.State, s.st.State, s.st.ErrKind, s.st.Title))
	}
	changed := s.st != prev
	s.mu.Unlock()
	if changed {
		s.notify()
	}
}

func (s *Session) notify() {
	if s.opts.OnChange == nil {
		return
	}
	s.notifyMu.Lock()
	defer s.notifyMu.Unlock()
	st := s.Snapshot()
	func() {
		defer func() {
			if r := recover(); r != nil {
				s.logEvent("OnChange 回调异常: %v", r)
			}
		}()
		s.opts.OnChange(st)
	}()
}

func (s *Session) setError(st *Status, kind ErrKind, title, hint string) {
	st.State = StateError
	st.ErrKind = kind
	st.Title = title
	st.Hint = hint
	st.HintLevel = HintError
	st.NextRetryAt = time.Time{}
}

// logEvent 记一条守护自己的日志(打码后写入环形缓冲)。
func (s *Session) logEvent(format string, args ...any) {
	s.logs.add(time.Now().Format("01-02 15:04:05") + " [juhe] " + s.redact(fmt.Sprintf(format, args...)))
}

func (s *Session) frpLog(line string) { s.logs.add(line) }

func (s *Session) redact(msg string) string {
	s.mu.Lock()
	l := s.cachedLease
	s.mu.Unlock()
	if l == nil {
		return msg
	}
	return redactSecrets(msg, []string{l.Params.Token, l.Params.Socks5Pass, l.Params.LeaseToken})
}

// Redact 把 text 里出现的当前线路敏感信息(frp token / socks5 口令 / 租约令牌 / 代码本身)替换成 ***。
// 给诊断信息做最后一道打码用：代码 = socks5 地址(含口令)，同样不能外露。
func (s *Session) Redact(text string) string {
	s.mu.Lock()
	l := s.cachedLease
	code := s.st.Code
	s.mu.Unlock()
	secrets := []string{code}
	if l != nil {
		secrets = append(secrets, l.Code, l.Params.Token, l.Params.Socks5Pass, l.Params.LeaseToken)
	}
	return redactSecrets(text, secrets)
}

// ---- actor ----

type outcomeKind int

const (
	outStopped     outcomeKind = iota
	outRestart                 // 重启 frp(不重新发码)，退避后再来
	outAuth                    // 登录被拒：重新发码
	outConflict                // 端口长期被占：换端口
	outUnavailable             // 端口在服务器上不可用(port unavailable / not allowed)：立即换端口
	outFatal                   // 参数本身有问题，重试没用
)

type outcome struct {
	kind        outcomeKind
	reason      string
	reprovision bool // 重启前顺便重新发码(失败就沿用旧参数)
}

// supervisor 是 actor 的私有状态，只在 run 的 goroutine 里访问。
type supervisor struct {
	s   *Session
	ctx context.Context

	lease          *Lease
	needProvision  bool
	optionalProv   bool // 这次发码失败(网络)时可以沿用 lease
	rotate         bool
	rotated        bool // 本轮故障已经换过一次端口
	authFailures   int
	attempt        int
	reconnecting   bool // 已掉过线：新起的隧道显示为 reconnecting 而不是 connecting
	loggedDialSkip bool
}

func (s *Session) run(ctx context.Context, done chan struct{}, rotate bool) {
	defer close(done)
	r := &supervisor{s: s, ctx: ctx, rotate: rotate, needProvision: true}
	s.mu.Lock()
	if s.cachedLease != nil {
		l := *s.cachedLease
		r.lease = &l
		r.optionalProv = !rotate // 有上次的参数：发码服务器连不上时先用旧参数把隧道拉起来
	}
	s.mu.Unlock()

	for ctx.Err() == nil {
		if !r.step() {
			return
		}
	}
}

// step 跑一轮(发码 → 隧道)，返回 false 表示 actor 应当退出(停止或进入 error)。
// actor 里任何 panic 都当成一次普通故障：记日志、退避、继续。
func (r *supervisor) step() (cont bool) {
	defer func() {
		if p := recover(); p != nil {
			r.s.logEvent("守护内部异常: %v", p)
			r.attempt++
			cont = r.backoff(ErrKindNetwork, "连接中断，正在自动重连", "内部异常，已自动恢复。")
		}
	}()

	if r.needProvision {
		if !r.provision() {
			return false
		}
	}
	out := r.runTunnel()
	if r.ctx.Err() != nil {
		return false
	}
	switch out.kind {
	case outStopped:
		return false
	case outFatal:
		r.fail(ErrKindConfig, "线路参数无效", "后端下发的线路参数无效："+out.reason+"\n请联系提供方。")
		return false
	case outAuth:
		// token 变了(服务端改了配置)：重新发码拿新 token。第一次立刻重发；
		// 仍被拒就按退避一直重试——服务端修好后能自己恢复，不用客户动手。
		r.authFailures++
		r.needProvision, r.optionalProv, r.rotate = true, false, false
		r.s.logEvent("服务器拒绝登录(%s)，重新获取线路(第 %d 次)", out.reason, r.authFailures)
		r.setLastError(out.reason)
		if r.authFailures >= 2 {
			r.attempt++
			return r.backoff(ErrKindAuth, "服务器拒绝登录，正在重试",
				"服务器认证失败，可能是服务端配置正在变更，会自动重试。长时间未恢复请联系提供方。")
		}
		return true
	case outConflict, outUnavailable:
		if r.rotated {
			r.fail(ErrKindConflict, "线路被占用",
				"这台电脑的端口一直被其他连接占用，自动换过一次端口仍未恢复。\n"+
					"常见于把本软件的数据目录复制到了另一台电脑上同时运行。点「重试」再试；仍失败请联系提供方。")
			return false
		}
		r.rotated, r.rotate, r.needProvision, r.optionalProv = true, true, true, false
		r.s.logEvent("端口不可用(%s)，向后端申请换端口", out.reason)
		r.setLastError(out.reason)
		return true
	default: // outRestart
		r.attempt++
		r.setLastError(out.reason)
		if out.reprovision {
			r.needProvision, r.optionalProv = true, true
		}
		r.s.logEvent("重启隧道(第 %d 次): %s", r.attempt, out.reason)
		return r.backoff(ErrKindNetwork, "", "")
	}
}

// provision 向后端换取线路参数，失败时按类别处理。返回 false 表示 actor 应退出。
func (r *supervisor) provision() bool {
	for {
		r.s.apply(r.ctx, func(st *Status) {
			st.NextRetryAt = time.Time{}
			if st.State == StateReconnecting {
				return // 重试中：保持"正在重连"的标题和已断开时长，不来回闪
			}
			st.State = StateProvisioning
			st.Title = "正在获取线路…"
			st.Hint = ""
			st.HintLevel = HintInfo
			st.ErrKind = ErrKindNone
		})
		lease, err := r.s.prov.Provision(r.ctx, r.rotate)
		if r.ctx.Err() != nil {
			return false
		}
		if err == nil {
			r.accept(lease)
			return true
		}
		pe := &ProvisionError{Kind: ErrKindNetwork, Msg: err.Error(), Err: err}
		errors.As(err, &pe)
		r.setLastError(pe.Msg)
		r.s.logEvent("获取线路失败(%s): %s", pe.Kind, pe.Msg)

		switch pe.Kind {
		case ErrKindLicense:
			title := "服务器拒绝分配线路"
			if pe.Status == http.StatusUnauthorized || pe.Status == http.StatusForbidden {
				title = "授权无效"
			}
			r.fail(ErrKindLicense, title, pe.Msg)
			return false
		case ErrKindConfig:
			r.fail(ErrKindConfig, "未配置", pe.Msg+"\n请联系提供方。")
			return false
		case ErrKindRejected:
			if r.rotate {
				// 后端认为端口其实没被占，不给换：继续用原来的线路再试一次，
				// 如果冲突还在，下一次就会进 error(conflict)。
				r.rotate = false
				r.s.logEvent("后端未同意换端口(%s)，继续使用原线路", pe.Msg)
				if r.lease != nil {
					r.needProvision = false
					return true
				}
				continue
			}
			r.fail(ErrKindLicense, "服务器拒绝分配线路", pe.Msg)
			return false
		default: // ErrKindNetwork：连不上发码服务器 / 5xx
			if r.optionalProv && r.lease != nil {
				r.s.logEvent("发码服务器暂时连不上，先用上次的线路参数")
				r.needProvision, r.optionalProv = false, false
				return true
			}
			r.attempt++
			title, hint := "无法连接发码服务器，正在重试", "请检查本机网络。会自动重试，无需任何操作。\n("+pe.Msg+")"
			if pe.ServerBusy { // 服务器连得上，只是暂时分配不了(端口池满 / 限流)：别让用户去查自己的网络
				title, hint = "发码服务器繁忙，正在重试", "服务器暂时无法分配线路，会自动重试，无需任何操作。\n("+pe.Msg+")"
			} else if pe.Status >= 400 { // 连上了但服务器那边出错(网关 4xx/5xx 页): 同样不是用户网络的问题
				title, hint = "发码服务器暂时不可用，正在重试", "服务器暂时无法响应，会自动重试，无需任何操作。\n("+pe.Msg+")"
			}
			if !r.backoff(ErrKindNetwork, title, hint) {
				return false
			}
		}
	}
}

func (r *supervisor) accept(l Lease) {
	old := r.lease
	r.lease = &l
	r.needProvision, r.optionalProv, r.rotate = false, false, false
	if old != nil && old.Params.RemotePort != l.Params.RemotePort {
		r.s.logEvent("线路端口变更 %d → %d", old.Params.RemotePort, l.Params.RemotePort)
	}
	if l.Info.PortBusy {
		r.s.logEvent("后端提示端口 %d 仍被占用(多半是上次的连接还没过期)，将等待释放", l.Params.RemotePort)
	}
	r.s.mu.Lock()
	r.s.cachedLease = &l
	if r.s.firstCode == "" {
		r.s.firstCode = l.Code
	}
	changed := l.Code != r.s.firstCode
	r.s.mu.Unlock()
	r.s.apply(r.ctx, func(st *Status) {
		st.Code = l.Code
		st.CodeChanged = changed
		st.ServerAddr = l.Params.ServerAddr
		st.RemotePort = l.Params.RemotePort
		st.LeaseSticky = l.Info.Sticky
	})
}

// runTunnel 用当前参数起一条隧道并看护它，直到需要重启 / 换端口 / 停止。
func (r *supervisor) runTunnel() outcome {
	p := r.lease.Params
	tun, err := r.s.newTunnel(p, r.s.frpLog)
	if err != nil {
		return outcome{kind: outFatal, reason: err.Error()}
	}
	defer tun.Stop()

	t := r.s.t
	var (
		online        bool
		onlineSince   time.Time
		lostSince     time.Time // 在线时开始异常的时刻(去抖用)
		waitSince     = time.Now()
		waitLimit     = t.ConnectTimeout
		conflictSince time.Time
		probeFails    int
		probeOK       bool
		probing       bool
		nextProbe     time.Time
		lastWall      = r.s.wallNow()
	)
	probeCh := make(chan error, 1)
	probeCtx, probeCancel := context.WithCancel(r.ctx)
	defer probeCancel()

	if r.reconnecting {
		r.setReconnecting("", "")
	} else {
		r.s.apply(r.ctx, func(st *Status) {
			st.State = StateConnecting
			st.Title = "正在连接服务器…"
			st.Hint = "一般几秒内完成。"
			st.HintLevel = HintInfo
			st.ErrKind = ErrKindNone
			st.NextRetryAt = time.Time{}
		})
	}

	ticker := time.NewTicker(t.Poll)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return outcome{kind: outStopped}
		case <-tun.Done():
			return outcome{kind: outRestart, reason: fmt.Sprintf("frp 客户端退出: %v", tun.Status().RunErr)}
		case perr := <-probeCh:
			probing = false
			now := time.Now()
			if perr == nil {
				if !probeOK {
					r.s.logEvent("端到端探测通过(%s:%d 上的 SOCKS5 认证成功)", p.ServerAddr, p.RemotePort)
				}
				probeFails, probeOK = 0, true
				nextProbe = now.Add(t.ProbeInterval)
				continue
			}
			if stg := probeStageOf(perr); !probeOK && (stg == probeStageDial || stg == probeStageGreeting) {
				// 从没探通过，而且是连不上 / 连上了却没有 SOCKS5 应答：这台电脑的网络环境下探测不可用
				// (线路端口只对 wxbot 服务器开放；本机 Clash 等 TUN 代理会先在本地接住连接再断开，落在 greeting；
				// 公司防火墙)。不据此判断隧道坏了，以 frp 状态为准。认证被拒(端口上是别人的 SOCKS5)仍然计数。
				if !r.loggedDialSkip {
					r.loggedDialSkip = true
					r.s.logEvent("本机无法从外部探测线路端口(%v)，改以 frp 状态为准", perr)
				}
				nextProbe = now.Add(t.ProbeInterval)
				continue
			}
			probeFails++
			r.s.logEvent("端到端探测失败(%d/%d): %v", probeFails, t.ProbeFailLimit, perr)
			if probeFails >= t.ProbeFailLimit {
				return outcome{kind: outRestart, reason: "端到端探测连续失败: " + perr.Error()}
			}
			nextProbe = now.Add(t.ProbeRetry)
			continue
		case <-ticker.C:
		}

		now := time.Now()
		wall := r.s.wallNow()
		if jump := wall.Sub(lastWall); online && jump > t.Poll+t.WallJump {
			r.s.logEvent("系统时间跳变 %s(可能刚从休眠唤醒)，立即检查线路", jump.Round(time.Second))
			nextProbe = now
		}
		lastWall = wall

		st := tun.Status()
		if st.AuthFailed {
			return outcome{kind: outAuth, reason: st.LoginErr}
		}

		if st.running() {
			lostSince, conflictSince = time.Time{}, time.Time{}
			if !online {
				online, onlineSince = true, now
				r.onOnline()
				nextProbe = now // 上线立即探测一次
			}
			if r.attempt > 0 && now.Sub(onlineSince) >= t.AttemptReset {
				r.attempt = 0
				r.s.apply(r.ctx, func(st *Status) { st.Attempt = 0 })
			}
		} else {
			if online {
				if lostSince.IsZero() {
					lostSince = now
				}
				if now.Sub(lostSince) < t.Debounce {
					continue
				}
				online, probeFails = false, 0
				waitSince, waitLimit = lostSince, t.ReconnectTimeout
				r.onLost(lostSince, describeTunnel(st))
			}

			isStartErr := st.Ctl == ctlUp && st.Phase == frpproxy.ProxyPhaseStartErr
			switch {
			case isStartErr && isConflictErr(st.ProxyErr):
				if conflictSince.IsZero() {
					conflictSince = now
					r.s.logEvent("端口 %d 被占用(%s)，等待服务器释放旧连接", p.RemotePort, st.ProxyErr)
				}
			case isStartErr && isUnavailableErr(st.ProxyErr):
				return outcome{kind: outUnavailable, reason: st.ProxyErr}
			case isStartErr || st.Ctl != ctlUp:
				// 换了一种拒绝原因，或控制连接断了(frps 重启等)：不再是"等旧连接过期"，重新计连接超时。
				// 注意 frp 每 30s 重发注册时会短暂处于 "wait start"，那不算冲突解除，计时继续。
				if !conflictSince.IsZero() {
					conflictSince, waitSince = time.Time{}, now
				}
			}
			if !conflictSince.IsZero() {
				if now.Sub(conflictSince) >= t.ConflictWait {
					return outcome{kind: outConflict, reason: "端口被占用超过 " + t.ConflictWait.String()}
				}
				r.setConflictWaiting()
				continue // 冲突由 frp 每 30s 自动重试注册，不计入连接超时
			}

			reason := describeTunnel(st)
			r.updateWaitingHint(st, reason)
			if now.Sub(waitSince) >= waitLimit {
				return outcome{
					kind:        outRestart,
					reason:      fmt.Sprintf("%s 内未建立隧道: %s", waitLimit, reason),
					reprovision: isStartErr, // 被 frps 拒绝注册(比如租约校验不过)：顺便重新发码
				}
			}
		}

		if online && !probing && !nextProbe.IsZero() && !now.Before(nextProbe) {
			probing = true
			go func() {
				defer func() {
					if rec := recover(); rec != nil {
						probeCh <- fmt.Errorf("探测异常: %v", rec)
					}
				}()
				probeCh <- probeSocks5(probeCtx, p.ServerAddr, p.RemotePort, p.Socks5User, p.Socks5Pass, t.ProbeTimeout)
			}()
		}
	}
}

func (r *supervisor) onOnline() {
	r.reconnecting, r.rotated, r.authFailures = false, false, 0
	r.s.logEvent("隧道已上线: %s:%d", r.lease.Params.ServerAddr, r.lease.Params.RemotePort)
	r.s.apply(r.ctx, func(st *Status) {
		st.State = StateOnline
		st.Title = "已连接 · 出口为本机网络"
		st.ErrKind = ErrKindNone
		st.NextRetryAt = time.Time{}
		st.LastOnlineAt = time.Now()
		switch {
		case st.CodeChanged:
			st.Hint = "线路已更换，代码有变化：请把新代码重新粘贴到 wxbot。"
			st.HintLevel = HintWarn
		case !st.LeaseSticky:
			// 老后端每次随机分配端口：不能承诺代码固定。
			st.Hint = "请保持本软件运行（可最小化，不要关闭）。重开软件后代码会变化，需要重新粘贴到 wxbot。"
			st.HintLevel = HintInfo
		default:
			st.Hint = "这台电脑的代码是固定的，重开软件也不变，无需重新粘贴。请保持本软件运行（可最小化，不要关闭）。"
			st.HintLevel = HintInfo
		}
	})
}

func (r *supervisor) onLost(at time.Time, reason string) {
	r.reconnecting = true
	r.s.logEvent("隧道掉线: %s", reason)
	r.s.apply(r.ctx, func(st *Status) { st.Disconnects++ })
	r.setReconnecting("", "")
	r.setLastError(reason)
}

const reconnectHint = "期间 wxbot 经本机出口的连接会失败；恢复后自动可用，无需重新粘贴代码。请检查网络，并避免电脑休眠。"

func (r *supervisor) reconnectTitle() string {
	if r.attempt > 0 {
		return fmt.Sprintf("连接中断，正在自动重连（第 %d 次）", r.attempt)
	}
	return "连接中断，正在自动重连"
}

// setReconnecting 进入 / 保持 reconnecting。title/hint 为空时用默认文案。
func (r *supervisor) setReconnecting(title, hint string) {
	if title == "" {
		title = r.reconnectTitle()
	}
	if hint == "" {
		hint = reconnectHint
	}
	attempt := r.attempt
	r.s.apply(r.ctx, func(st *Status) {
		st.State = StateReconnecting
		st.Title = title
		st.Hint = hint
		st.HintLevel = HintWarn
		st.ErrKind = ErrKindNetwork
		st.Attempt = attempt
		st.NextRetryAt = time.Time{}
	})
}

func (r *supervisor) setConflictWaiting() {
	r.s.apply(r.ctx, func(st *Status) {
		if st.State != StateReconnecting {
			st.State = StateConnecting
		}
		st.Title = "等待服务器释放上次的连接…"
		st.Hint = "上次异常退出/休眠留下的连接还没过期，会自动重试（约 1–2 分钟），不用任何操作。"
		st.HintLevel = HintWarn
		st.ErrKind = ErrKindConflict
		st.NextRetryAt = time.Time{}
	})
}

// updateWaitingHint 在"还没上线"期间刷新文案：冲突解除后恢复普通文案；connecting 时把 frp 给出的原因
// (比如连不上服务器)显示出来。reconnecting 保持默认文案，原因进日志和 LastError。
func (r *supervisor) updateWaitingHint(st tunnelStatus, reason string) {
	title := r.reconnectTitle()
	r.s.apply(r.ctx, func(s *Status) {
		if s.State == StateReconnecting {
			if s.ErrKind == ErrKindConflict {
				s.ErrKind, s.Title, s.Hint, s.HintLevel = ErrKindNetwork, title, reconnectHint, HintWarn
			}
			return
		}
		s.State = StateConnecting
		s.ErrKind = ErrKindNone
		s.Title = "正在连接服务器…"
		switch {
		case st.LoginErr != "" || st.Phase == frpproxy.ProxyPhaseStartErr:
			s.Hint = reason + "\n会自动重试，无需任何操作。"
			s.HintLevel = HintWarn
		default:
			s.Hint = "一般几秒内完成。"
			s.HintLevel = HintInfo
		}
	})
}

// backoff 进入 reconnecting 并等待第 attempt 次的退避时间。返回 false 表示等待期间被停止。
func (r *supervisor) backoff(kind ErrKind, title, hint string) bool {
	d := backoffDelay(r.attempt, r.s.t.Backoff, r.s.t.Jitter, nil)
	r.reconnecting = true
	r.setReconnecting(title, hint)
	next := time.Now().Add(d)
	r.s.apply(r.ctx, func(st *Status) {
		st.ErrKind = kind
		st.NextRetryAt = next
	})
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-r.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *supervisor) fail(kind ErrKind, title, hint string) {
	r.s.logEvent("进入错误状态(%s): %s", kind, strings.ReplaceAll(hint, "\n", " "))
	r.s.apply(r.ctx, func(st *Status) { r.s.setError(st, kind, title, hint) })
}

func (r *supervisor) setLastError(msg string) {
	msg = r.s.redact(msg)
	r.s.apply(r.ctx, func(st *Status) { st.LastError = msg })
}

// describeTunnel 把 frp 状态翻译成一句人话(用于提示和日志)。
func describeTunnel(st tunnelStatus) string {
	switch {
	case st.LoginErr != "" && st.Ctl != ctlUp:
		return "连接服务器失败：" + st.LoginErr
	case st.Ctl == ctlNone:
		return "正在登录服务器"
	case st.Ctl == ctlLost:
		return "与服务器的连接已断开，frp 正在重连"
	case st.Phase == frpproxy.ProxyPhaseStartErr:
		return "服务器拒绝了代理注册：" + st.ProxyErr
	case st.Phase != "":
		return "代理状态：" + st.Phase
	}
	return ""
}

// isConflictErr：同名代理或端口已被(多半是自己上次残留的)会话占用。frp 会每 30s 自动重试注册。
func isConflictErr(e string) bool {
	return strings.Contains(e, "already exists") || strings.Contains(e, "port already used")
}

// isUnavailableErr：端口在 VPS 上根本绑不上 / 不在允许范围，等多久也没用，直接换端口。
func isUnavailableErr(e string) bool {
	return strings.Contains(e, "port unavailable") || strings.Contains(e, "port not allowed")
}
