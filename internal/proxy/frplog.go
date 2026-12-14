package proxy

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fatedier/beego/logs"
	frplog "github.com/fatedier/frp/pkg/util/log"
)

// frp v0.53 的日志是进程级全局 beego logger(frplog.Log)，默认同步写 stdout(-H windowsgui 下没人看得到)。
// 这里注册一个自定义 adapter 接管它：按隧道标签把每行分发给对应隧道，写进内存环形缓冲。
//
// 约束(来自 beego 实现)：WriteMsg 由 frp 各 goroutine 直接同步调用、互相之间没有加锁，
// 所以这里必须并发安全、且绝不能阻塞(只做字符串处理 + 短暂加锁，不做 I/O、不写 channel)。

const frpLogAdapterName = "juheproxy"

var (
	frpLogOnce sync.Once
	frpLogs    = &frpLogHub{sinks: map[string]*frpLogSink{}}
)

// installFrpLogger 全局只执行一次：注册 adapter(重复注册 beego 会 panic)、
// 替换掉默认的 console 输出、日志级别设为 info(默认 debug 会刷心跳日志)。
// 必须在第一个 frp Service 跑起来之前调用，之后 beego 的 outputs/level 不再变化，读写不会竞争。
func installFrpLogger() {
	frpLogOnce.Do(func() {
		logs.Register(frpLogAdapterName, func() logs.Logger { return frpLogAdapter{} })
		_ = frplog.Log.SetLogger(frpLogAdapterName) // 第一次 SetLogger 会清掉默认的 console 输出
		frplog.SetLogLevel("info")
	})
}

type frpLogAdapter struct{}

func (frpLogAdapter) Init(string) error { return nil }
func (frpLogAdapter) Destroy()          {}
func (frpLogAdapter) Flush()            {}

func (frpLogAdapter) WriteMsg(when time.Time, msg string, level int) error {
	defer func() { _ = recover() }() // 日志处理出问题也不能把 frp 的 goroutine 带崩
	frpLogs.dispatch(when, msg, level)
	return nil
}

// frpLogSink 是一条隧道的日志接收端。handle 必须快速返回、不阻塞。
// broadcast=true 表示这行不带任何隧道标签(frp 包级日志)：只能记进日志，不能拿来驱动隧道状态。
type frpLogSink struct {
	tag     string   // xlog 前缀，frp 日志里形如 "[juhe-3]"
	secrets []string // 需要打码的敏感串(token / socks5 口令 / lease 令牌)
	handle  func(line string, level int, broadcast bool)
}

// juheTagRe 匹配隧道标签 "[juhe-N]"(每条隧道一个 xlog 前缀，见 newFrpTunnel)。
var juheTagRe = regexp.MustCompile(`\[juhe-[0-9]+\]`)

type frpLogHub struct {
	mu    sync.RWMutex
	sinks map[string]*frpLogSink
}

func (h *frpLogHub) add(s *frpLogSink) {
	h.mu.Lock()
	h.sinks[s.tag] = s
	h.mu.Unlock()
}

func (h *frpLogHub) remove(tag string) {
	h.mu.Lock()
	delete(h.sinks, tag)
	h.mu.Unlock()
}

// dispatch 把一行 frp 日志交给带对应标签的隧道。
//   - 带 [juhe-N] 标签、且这条隧道还登记着 → 只给它；
//   - 带标签、但那条隧道已经 Stop 摘掉了 → 丢弃。★不能当成"无标签"广播：停掉的隧道里 frp 的重连登录
//     还可能在飞(Service.Run 不等它，登录读超时 10s 也不看 ctx)，它迟到的"服务器拒绝登录"会被下一条健康隧道
//     当成自己的，把在线隧道判成 AuthFailed 拆掉(审查 F1)；
//   - 完全不带标签的行(frp 包级日志)发给所有隧道，但标记 broadcast：只进日志，不驱动任何隧道的状态。
//
// 打码用所有隧道的敏感串，避免一条隧道的口令出现在另一条隧道的日志里。
func (h *frpLogHub) dispatch(when time.Time, msg string, level int) {
	tag := ""
	if m := juheTagRe.FindString(msg); m != "" {
		tag = m[1 : len(m)-1]
	}
	h.mu.RLock()
	var targets []*frpLogSink
	var secrets []string
	for _, s := range h.sinks {
		secrets = append(secrets, s.secrets...)
		if tag == "" || s.tag == tag {
			targets = append(targets, s)
		}
	}
	h.mu.RUnlock()
	if len(targets) == 0 {
		return
	}
	line := when.Format("01-02 15:04:05") + " " + redactSecrets(msg, secrets)
	for _, s := range targets {
		s.handle(line, level, tag == "")
	}
}

// redactSecrets 把 s 里出现的敏感串替换成 ***。太短的串(<4)不处理，避免误伤正常文字。
func redactSecrets(s string, secrets []string) string {
	for _, sec := range secrets {
		if len(sec) >= 4 && strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}

// logRing 是固定容量的并发安全环形日志缓冲。
type logRing struct {
	mu    sync.Mutex
	buf   []string
	start int
	n     int
}

func newLogRing(capacity int) *logRing {
	if capacity < 1 {
		capacity = 1
	}
	return &logRing{buf: make([]string, capacity)}
}

func (r *logRing) add(line string) {
	r.mu.Lock()
	if r.n < len(r.buf) {
		r.buf[(r.start+r.n)%len(r.buf)] = line
		r.n++
	} else {
		r.buf[r.start] = line
		r.start = (r.start + 1) % len(r.buf)
	}
	r.mu.Unlock()
}

// lines 返回按时间顺序排列的副本。
func (r *logRing) lines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, r.n)
	for i := 0; i < r.n; i++ {
		out[i] = r.buf[(r.start+i)%len(r.buf)]
	}
	return out
}
