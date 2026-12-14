// provisiond —— 发码后端。客户端打开即调用 /api/provision，拿到出口端口 + SOCKS5 凭据 + “代码”。
//
//   - 新客户端带 installId(每台机器 crypto/rand 生成一次并持久化) → 【粘性租约】: 同一台机器永远拿到
//     同一个端口 / 同一组凭据 / 同一个 leaseToken / 字节级相同的代码 (跨客户端、服务端重启),
//     wxbot 里存的代码一直有效。租约存在 leasesFile(默认配置旁 leases.json, 0600)。
//   - 老客户端(只有 client=12hex 主机名哈希, 没有 installId) → 跟以前一样每次随机端口 + 随机凭据,
//     但只从空闲集合里挑: 不会拿到别人的租约端口 / reservedPorts / 正在监听的端口。
//
// 另起一个只听 127.0.0.1 的监听(pluginListen)给 frps 当 NewProxy 插件(见 plugin.go):
// 租约端口只允许带对 leaseToken 的客户端注册, 防止客户离线时被人抢注。pluginMode 默认 "audit"
// (只记日志「将拒绝」, 一律放行), 观察无误报后改 "enforce" 并只重启 provisiond (不用动 frps)。
// 老客户端的端口尽量不分配成新租约 (legacyQuarantineDays 隔离期, 见 internal/lease), 且新租约永远
// 给老客户端留 legacyReservePorts 个端口; 发码接口按来源 IP 限流 (见 ratelimit.go)。
//
// ★可用性优先 (frps 挂着插件时是 fail-closed、无超时: 插件口不通 = 所有新注册被拒, 老客户端也一样):
//   - 插件口 / 公网口 绑不上或意外退出都不退出进程, 后台重试, /api/health 报告状态 (返回 503);
//   - 租约库打不开 (主文件与 .bak 都坏) 时进入【降级模式】: 插件照常应答但不做租约校验 (= 没有插件时的旧行为),
//     发码接口回 503 —— 绝不空库发码, 也不让 frps 因此拒掉所有老客户端的重连;
//   - 配置文件写错仍然直接退出: 改配置后先跑 `provisiond -check -c <配置>` (只读, 不碰任何文件和端口)。
//   - SIGTERM/SIGINT: 把只在内存里的记账 / 老客户端端口痕迹落盘后退出。
//
// 服务器机密(封装私钥)只在网关; 日志里绝不打 frp token / socks5 密码 / leaseToken / installId 全文。
// 默认开放模式(无需授权码)；如需收费控制，把 requireLicense 设为 true 并提供 licenses.json。
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"juheproxy/internal/lease"
	"juheproxy/internal/proxycode"
)

type ServerConfig struct {
	Listen         string `json:"listen"`
	FrpServerAddr  string `json:"frpServerAddr"`
	FrpServerPort  int    `json:"frpServerPort"`
	FrpToken       string `json:"frpToken"`
	PortStart      int    `json:"portStart"`
	PortEnd        int    `json:"portEnd"`
	RequireLicense bool   `json:"requireLicense"` // 默认 false = 开放模式
	LicensesFile   string `json:"licensesFile"`   // requireLicense=true 时生效
	// ProxyCodeSealPubKey: 网关的代理代码【公钥】(base64, 32B)。配了 → 发【加密版】代码
	// (只有网关私钥能解, 用户看不到明文出口); 留空 → 发老【明文版】base64(socks5://...), 兼容旧部署。
	ProxyCodeSealPubKey string `json:"proxyCodeSealPubKey"`

	// ↓ 粘性租约 (全部可选, 老配置不改也能跑)
	LeasesFile       string `json:"leasesFile"`       // 默认: 配置文件同目录的 leases.json; 相对路径按配置文件目录解析
	ReservedPorts    []int  `json:"reservedPorts"`    // 池内永不分配的端口, 按实际环境配置
	LeaseSoftTTLDays int    `json:"leaseSoftTTLDays"` // 默认 30: 闲置超过它的租约, 池满时可被挤掉
	LeaseHardTTLDays int    `json:"leaseHardTTLDays"` // 默认 180: 闲置超过它且端口不在监听 → sweeper 删除
	// PluginListen: frps NewProxy 插件监听地址, 默认 "127.0.0.1:8089" (只给同机 frps 用, 别暴露公网);
	// 配成 "" 关闭插件。绑不上时【不退出】(否则公网 :8088 发码也跟着停): 每几秒重试, 日志告警,
	// /api/health 返回 503 + "plugin":"down"。frps 挂着插件时插件口不通 = 所有新注册都被拒, 务必盯住。
	PluginListen string `json:"pluginListen"`
	// PluginMode: "audit"(默认) = 照常计算判定, 要拒的只记日志, 一律回放行; "enforce" = 真拒。
	PluginMode string `json:"pluginMode"`
	// LegacyQuarantineDays: 老客户端端口隔离期(天), 默认 30 (覆盖长假休眠); 0 = 关闭。隔离期内被看到在监听
	// (非租约)或作为临时端口发出过的端口, 尽量不分配成新的粘性租约端口 (实在没有别的端口才用, 并告警)。
	LegacyQuarantineDays int `json:"legacyQuarantineDays"`
	// LegacyQuarantineSeedPorts: 可选, 已知老客户端在用的端口 (例: wxbot 里已存代码的端口)。
	// 只在开始记录后的头一个隔离期内生效 (按开始记录的时间打戳, 重启不延长)。
	LegacyQuarantineSeedPorts []int `json:"legacyQuarantineSeedPorts"`
	// LegacyReservePorts: 新粘性租约永远给老客户端留着的可用端口数。默认 -1 = 自动 (池子的 10%, 至少 1);
	// 0 = 不留。有人编 installId 刷租约也刷不死老客户端 (以前刷满池子后老客户端一律 503)。
	LegacyReservePorts int `json:"legacyReservePorts"`
	// RateLimit: 发码接口按来源 IP 限流, 见 ratelimit.go。不写 = 默认值。
	RateLimit *RateLimitConfig `json:"rateLimit,omitempty"`
	// StickyOnly: 只服务新客户端 (带 installId 的粘性租约)。给与老客户端分开部署的新 frps 配套的那个 provisiond 用:
	// 老式发码 (无 installId) 一律 400; frps 插件对不属于任何租约的端口也拒绝 (这台 frps 上不该有老客户端),
	// 老客户端相关的端口隔离 / 预留没有意义, 强制为 0。老客户端继续由原来那台 frps + provisiond 服务, 互不影响。
	StickyOnly bool `json:"stickyOnly"`
}

const (
	pluginModeAudit   = "audit"
	pluginModeEnforce = "enforce"
)

type License struct {
	ExpiresAt int64 `json:"expiresAt"`
}

type server struct {
	cfg      ServerConfig
	mu       sync.Mutex
	licenses map[string]License
	leases   *lease.Store // nil = 降级模式 (租约库打不开), 见 degraded
	degraded string       // 非空 = 降级原因: 插件不做租约校验, 发码回 503
	coder    codeMaker
	enforce  bool // pluginMode == "enforce"
	limits   *limits
	plugin   listenerState
	public   listenerState
}

// listenerState 一个监听口的当前状态 (给 /api/health 和日志用)。
type listenerState struct {
	mu   sync.Mutex
	up   bool
	addr string
	err  string
}

func (l *listenerState) set(up bool, addr string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.up, l.addr, l.err = up, addr, ""
	if err != nil {
		l.err = err.Error()
	}
}

func (l *listenerState) get() (up bool, addr, err string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.up, l.addr, l.err
}

// codeMaker 实现 lease.Coder: 按配置把 (端口, 凭据) 封成代码。
type codeMaker struct {
	host    string
	pub     [32]byte
	hasSeal bool
	sealID  string // 进指纹: 换公钥 / 开关封装 → 指纹变 → 重新封
}

func newCodeMaker(cfg ServerConfig) codeMaker {
	pub, hasSeal := proxycode.ParseSealPubKey(cfg.ProxyCodeSealPubKey)
	c := codeMaker{host: cfg.FrpServerAddr, pub: pub, hasSeal: hasSeal, sealID: "plain"}
	if hasSeal {
		c.sealID = "seal:" + base64.StdEncoding.EncodeToString(pub[:])
	}
	return c
}

func (c codeMaker) Fingerprint(port int, user, pass string) string {
	return lease.Fingerprint(c.host, port, user, pass, c.sealID)
}

// Encode 有配公钥 → 发加密版 (用户复制到的是密文, 只有网关能解); 未配 → 回退明文版 (兼容旧部署)。
func (c codeMaker) Encode(port int, user, pass string) string {
	return proxycode.EncodeSealed(proxycode.Payload{Host: c.host, Port: port, User: user, Pass: pass}, c.pub, c.hasSeal)
}

func main() {
	cfgPath := flag.String("c", "provisiond-config.json", "后端配置文件")
	check := flag.Bool("check", false, "只读检查配置与租约库 (不写任何文件、不监听端口), 通过退出 0; 改配置/重启前先跑一次")
	flag.Parse()
	if *check {
		os.Exit(runCheck(*cfgPath, os.Stdout))
	}

	cfg, err := loadServerConfig(*cfgPath)
	if err != nil {
		log.Fatal(err) // 配置写错: 改配置前用 -check 先验
	}
	s, err := newServer(cfg, func() map[int]bool { return lease.ListeningPorts() }, nil)
	if err != nil {
		// 典型: leases.json 与 .bak 都损坏。绝不空库发码 (会给所有客户换端口, 打断 wxbot 里存的代码),
		// 但也不能退出: frps 挂着插件时 provisiond 不在 = 所有新注册 (含老客户端重连) 都被拒。
		s = newDegradedServer(cfg, err)
		log.Printf("严重: 租约库打不开: %v", err)
		log.Printf("严重: 进入降级模式 —— frps 插件照常应答但不校验租约 (等于没有插件), 发码接口一律 503; 修好租约库后重启 provisiond")
	}
	if s.cfg.RequireLicense {
		s.loadLicenses()
	}
	if !lease.ProcNetReadable() {
		log.Printf("警告: 读不到 /proc/net/tcp{,6}, 「端口是否在监听」检查失效 (只有 reservedPorts 生效); frps 必须与 provisiond 同机")
	}
	if s.leases != nil {
		// 每分钟: 续期在线租约 + 记录老客户端端口 (隔离痕迹) + 合并落盘内存里的记账。
		go s.sweepLoop(time.Minute)
	}

	if cfg.PluginListen != "" {
		go s.serveForever("frps 插件", cfg.PluginListen, s.pluginMux(), &s.plugin, 5*time.Second, 10*time.Second)
		log.Printf("frps 插件模式: %s", s.pluginModeName())
	} else {
		log.Printf("frps 插件监听已关闭 (pluginListen 为空)")
	}
	if cfg.LegacyQuarantineDays > 0 {
		if s.leases != nil {
			q, ql := s.leases.Quarantined()
			log.Printf("老客户端端口隔离: %d 天, 当前隔离 %d 个端口 (其中见过在监听 %d 个)", cfg.LegacyQuarantineDays, q, ql)
		}
	} else if cfg.StickyOnly {
		log.Printf("只服务新客户端 (stickyOnly): 老式发码一律拒绝, 插件拒绝无租约端口, 无老客户端端口隔离/预留")
	} else {
		log.Printf("警告: 老客户端端口隔离已关闭 (legacyQuarantineDays=0), 老客户端睡醒后的端口可能被新租约占走")
	}

	mode := "开放模式(无需授权码)"
	if s.cfg.RequireLicense {
		mode = "授权码模式"
	}
	active, parked := 0, 0
	if s.leases != nil {
		active, parked = s.leases.Count()
	}
	log.Printf("provisiond 监听 %s，出口端口池 %d-%d (保留 %v, 给老客户端预留 %d)，%s，租约 %d 条(暂存 %d) @ %s",
		s.cfg.Listen, s.cfg.PortStart, s.cfg.PortEnd, s.cfg.ReservedPorts, legacyReserveFor(s.cfg), mode, active, parked, s.cfg.LeasesFile)
	go s.serveForever("发码接口", s.cfg.Listen, s.publicMux(), &s.public, 10*time.Second, 30*time.Second)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	got := <-sig
	if s.leases != nil {
		if err := s.leases.Flush(); err != nil {
			log.Printf("退出前落盘失败: %v", err)
		}
	}
	log.Printf("收到 %v, 退出", got)
}

// listenRetry 监听口绑不上 / 意外退出后多久重试 (测试可改小)。
var listenRetry = 3 * time.Second

// serveForever 绑定 addr 并一直服务。绑不上 / 意外退出都【不退出进程】: 记日志 (节流), 每 listenRetry 重试。
// 原因: 公网发码口 和 回环插件口 在同一个进程里, 任何一个出问题就退出会连带另一个 (插件不通 = frps 拒所有
// 新注册; 发码不通 = 老客户端启动失败), 而端口被别的进程占着时 systemd 反复重启也修不好。
func (s *server) serveForever(name, addr string, h http.Handler, st *listenerState, readHeader, rw time.Duration) {
	for failures := 0; ; {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			st.set(false, addr, err)
			if failures%20 == 0 {
				log.Printf("错误: %s监听 %s 失败: %v (不退出, 每 %s 重试; /api/health 报 503)", name, addr, err, listenRetry)
			}
			failures++
			time.Sleep(listenRetry)
			continue
		}
		if failures > 0 {
			log.Printf("%s监听 %s 已恢复 (之前失败 %d 次)", name, addr, failures)
		}
		failures = 0
		st.set(true, ln.Addr().String(), nil)
		log.Printf("%s监听 %s", name, ln.Addr())
		srv := &http.Server{Handler: h, ReadHeaderTimeout: readHeader, ReadTimeout: rw, WriteTimeout: rw, IdleTimeout: 120 * time.Second}
		err = srv.Serve(ln)
		st.set(false, addr, err)
		log.Printf("错误: %s监听 %s 意外退出: %v, %s 后重新监听", name, addr, err, listenRetry)
		time.Sleep(listenRetry)
	}
}

// newServer 组装服务 (测试可注入 busy/now)。busy=nil → 不做「端口在监听」检查。
func newServer(cfg ServerConfig, busy func() map[int]bool, now func() time.Time) (*server, error) {
	s := &server{cfg: cfg, coder: newCodeMaker(cfg), enforce: cfg.PluginMode == pluginModeEnforce,
		limits: newLimits(cfg.RateLimit, now)}
	opt := leaseOptions(cfg, s.coder)
	opt.Busy, opt.Now, opt.Logf = busy, now, log.Printf
	st, err := lease.Open(opt)
	if err != nil {
		return nil, err
	}
	s.leases = st
	return s, nil
}

// newDegradedServer 租约库打不开时的降级服务: 插件照常应答 (不校验租约), 发码回 503。
func newDegradedServer(cfg ServerConfig, cause error) *server {
	return &server{cfg: cfg, coder: newCodeMaker(cfg), enforce: cfg.PluginMode == pluginModeEnforce,
		limits: newLimits(cfg.RateLimit, nil), degraded: cause.Error()}
}

func leaseOptions(cfg ServerConfig, coder lease.Coder) lease.Options {
	quarantine := time.Duration(cfg.LegacyQuarantineDays) * 24 * time.Hour
	if cfg.LegacyQuarantineDays <= 0 {
		quarantine = -1 // lease.Options: <0 = 关闭 (0 会被当成默认 30 天)
	}
	reserved := map[int]bool{}
	for _, p := range cfg.ReservedPorts {
		reserved[p] = true
	}
	return lease.Options{
		Path:      cfg.LeasesFile,
		PortStart: cfg.PortStart,
		PortEnd:   cfg.PortEnd,
		Reserved:  reserved,
		SoftTTL:   time.Duration(cfg.LeaseSoftTTLDays) * 24 * time.Hour,
		HardTTL:   time.Duration(cfg.LeaseHardTTLDays) * 24 * time.Hour,
		// 老客户端端口隔离, 见 ServerConfig.LegacyQuarantineDays
		QuarantineTTL:  quarantine,
		QuarantineSeed: cfg.LegacyQuarantineSeedPorts,
		LegacyReserve:  legacyReserveFor(cfg),
		Coder:          coder,
	}
}

// legacyReserveFor 给老客户端预留的端口数: 配置值 (>=0) 或 自动 = 池内可分配端口的 10% (至少 1)。
func legacyReserveFor(cfg ServerConfig) int {
	if cfg.LegacyReservePorts >= 0 {
		return cfg.LegacyReservePorts
	}
	usable := cfg.PortEnd - cfg.PortStart + 1
	seen := map[int]bool{}
	for _, p := range cfg.ReservedPorts {
		if p >= cfg.PortStart && p <= cfg.PortEnd && !seen[p] {
			seen[p] = true
			usable--
		}
	}
	r := usable / 10
	if r < 1 && usable >= 2 {
		r = 1
	}
	return r
}

// runCheck provisiond -check: 加载并校验配置, 以只读方式打开租约库 (不挪文件、不写文件、不监听端口)。
// 通过返回 0。给运维在「改配置 / 重启」之前用: 真启动时配置写错会直接退出 (frps 插件随之不通)。
func runCheck(path string, out io.Writer) int {
	cfg, err := loadServerConfig(path)
	if err != nil {
		fmt.Fprintf(out, "FAIL 配置: %v\n", err)
		return 1
	}
	opt := leaseOptions(cfg, newCodeMaker(cfg))
	opt.ReadOnly = true
	opt.Logf = func(format string, args ...any) { fmt.Fprintf(out, "  "+format+"\n", args...) }
	st, err := lease.Open(opt)
	if err != nil {
		fmt.Fprintf(out, "FAIL 租约库: %v (真启动会进入降级模式: 插件不校验租约, 发码 503)\n", err)
		return 1
	}
	active, parked := st.Count()
	fmt.Fprintf(out, "OK 配置 %s: listen=%s pluginListen=%q pluginMode=%s stickyOnly=%v 端口池 %d-%d 保留 %v 老客户端预留 %d 隔离 %d 天\n",
		path, cfg.Listen, cfg.PluginListen, cfg.PluginMode, cfg.StickyOnly, cfg.PortStart, cfg.PortEnd, cfg.ReservedPorts,
		legacyReserveFor(cfg), cfg.LegacyQuarantineDays)
	fmt.Fprintf(out, "OK 租约库 %s: 生效 %d 条, 暂存 %d 条 (只读检查, 未改动任何文件)\n", cfg.LeasesFile, active, parked)
	return 0
}

func (s *server) publicMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/provision", s.handleProvision)
	mux.HandleFunc("/api/health", s.handleHealth)
	return mux
}

// handleHealth 200 {"ok":true} = 一切正常 (与旧版逐字节相同, 外部探活按字符串比对也不受影响);
// 503 {"ok":false,...细节} = 插件口没在监听 (frps 挂着插件时所有新注册会被拒) 或 租约库降级。
func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	detail := map[string]any{"ok": false, "pluginMode": s.pluginModeName(), "leases": "ok", "plugin": "off"}
	healthy := true
	if s.degraded != "" {
		detail["leases"] = "degraded"
		healthy = false
	}
	if s.cfg.PluginListen != "" {
		if up, _, _ := s.plugin.get(); up {
			detail["plugin"] = "up"
		} else {
			detail["plugin"] = "down"
			healthy = false
		}
	}
	if healthy {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, detail)
}

func (s *server) sweepLoop(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for range t.C {
		touched, removed, err := s.leases.Sweep()
		if err != nil {
			log.Printf("租约 sweep 落盘失败: %v", err)
			continue
		}
		if touched > 0 || removed > 0 {
			log.Printf("租约 sweep: 续期(在线) %d 条, 删除(闲置超 %d 天) %d 条", touched, s.cfg.LeaseHardTTLDays, removed)
		}
	}
}

type provisionReq struct {
	License       string `json:"license"`
	Client        string `json:"client"`    // 老字段: 主机名哈希前 12 位, 只用于排查
	InstallID     string `json:"installId"` // 32 位小写 hex (也接受带横线的 UUID); 有它才粘性
	Rotate        bool   `json:"rotate"`    // 自己的端口被别人长期占着 → 要求换端口 (凭据不变)
	ClientVersion string `json:"clientVersion"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
}

type provisionResp struct {
	OK    bool       `json:"ok"`
	Error string     `json:"error,omitempty"`
	Frpc  *frpcParam `json:"frpc,omitempty"`
	Code  string     `json:"code,omitempty"`
	Lease *leaseInfo `json:"lease,omitempty"`
}

type frpcParam struct {
	ServerAddr string `json:"serverAddr"`
	ServerPort int    `json:"serverPort"`
	Token      string `json:"token"`
	RemotePort int    `json:"remotePort"`
	Socks5User string `json:"socks5User"`
	Socks5Pass string `json:"socks5Pass"`
	// LeaseToken 粘性租约的端口令牌 (老客户端/非粘性为空)。客户端必须放进 frp proxy 的
	// metadatas["lease"], frps NewProxy 插件据此确认端口归属。
	LeaseToken string `json:"leaseToken"`
}

type leaseInfo struct {
	Sticky   bool `json:"sticky"`   // true = 这台机器的固定端口/凭据/代码
	New      bool `json:"new"`      // true = 端口/代码跟这台机器之前拿到的不同 (首次 或 换了端口) → 提示去 wxbot 重贴
	PortBusy bool `json:"portBusy"` // true = 端口此刻已在监听 (多半是上次的僵尸隧道, ~70s 内释放) → 原地等, 别急着换
}

var hostHashRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

func (s *server) handleProvision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, provisionResp{Error: "只支持 POST"})
		return
	}
	ip := clientIP(r)
	if ok, first := s.limits.req.allow(ip); !ok {
		if first {
			log.Printf("限流: 来源 %s 发码请求过于频繁 (每分钟上限), 回 429", clean(ip, 45))
		}
		writeTooMany(w, "请求太频繁，请稍后再试")
		return
	}
	if s.leases == nil {
		writeJSON(w, 503, provisionResp{Error: "服务端租约库故障, 请稍后重试或联系管理员"})
		return
	}
	var req provisionReq
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) // 开放模式下空 body 也允许

	if s.cfg.RequireLicense {
		if err := s.checkLicense(strings.TrimSpace(req.License)); err != "" {
			writeJSON(w, 403, provisionResp{Error: err})
			return
		}
	}

	hostHash := strings.ToLower(strings.TrimSpace(req.Client))
	if !hostHashRe.MatchString(hostHash) {
		hostHash = ""
	}
	meta := fmt.Sprintf("client=%q v=%q os=%q arch=%q", clean(req.Client, 16), clean(req.ClientVersion, 24),
		clean(req.OS, 12), clean(req.Arch, 12))

	id := lease.NormalizeInstallID(req.InstallID)
	if id == "" {
		if s.cfg.StickyOnly {
			log.Printf("provision: 拒绝老式发码 (stickyOnly, installId 长度 %d) %s", len(req.InstallID), meta)
			writeJSON(w, http.StatusBadRequest, provisionResp{Error: "这个发码地址只服务新版客户端(wxbot本地代理 2.x)：请求里缺少本机 ID。若已是 2.x 请联系提供方"})
			return
		}
		if strings.TrimSpace(req.InstallID) != "" {
			log.Printf("provision: installId 格式不对(长度 %d), 按老客户端处理 %s", len(req.InstallID), meta)
		}
		s.provisionLegacy(w, meta, req.Rotate)
		return
	}

	if !s.leases.Has(id) && !s.allowNewLease(ip, id) {
		writeTooMany(w, "新线路申请太频繁，请稍后再试")
		return
	}
	var (
		res lease.Result
		err error
	)
	if req.Rotate {
		res, err = s.leases.Rotate(id)
		if errors.Is(err, lease.ErrNoLease) {
			res, err = s.leases.Acquire(id, hostHash) // 租约没了(被清理/挤掉): 直接给一条新的
		}
	} else {
		res, err = s.leases.Acquire(id, hostHash)
	}
	switch {
	case errors.Is(err, lease.ErrPortNotBusy):
		log.Printf("provision: id=%s 请求换端口被拒: 端口 %d 没有被占用 %s", lease.ShortID(id), res.Lease.Port, meta)
		writeJSON(w, 409, provisionResp{
			Error: fmt.Sprintf("端口 %d 当前没有被占用, 不需要换端口(换了会让已贴到 wxbot 的代码失效); 请直接重连", res.Lease.Port),
			Lease: &leaseInfo{Sticky: true},
		})
		return
	case errors.Is(err, lease.ErrPoolExhausted):
		log.Printf("告警: 端口池已满, id=%s 分配失败 %s", lease.ShortID(id), meta)
		writeJSON(w, 503, provisionResp{Error: "端口池已满, 请联系管理员"})
		return
	case err != nil:
		log.Printf("provision: id=%s 租约保存失败: %v", lease.ShortID(id), err)
		writeJSON(w, 500, provisionResp{Error: "服务端保存租约失败, 请稍后重试"})
		return
	}

	l := res.Lease
	event := "hit"
	switch {
	case res.Rotated:
		event = "rotate"
	case res.New:
		event = "new"
	}
	log.Printf("provision: sticky id=%s %s -> port=%d %s busy=%v", lease.ShortID(id), meta, l.Port, event, res.PortBusy)
	writeJSON(w, 200, provisionResp{
		OK:   true,
		Code: l.Code,
		Frpc: &frpcParam{
			ServerAddr: s.cfg.FrpServerAddr,
			ServerPort: s.cfg.FrpServerPort,
			Token:      s.cfg.FrpToken,
			RemotePort: l.Port,
			Socks5User: l.User,
			Socks5Pass: l.Pass,
			LeaseToken: l.Token,
		},
		Lease: &leaseInfo{Sticky: true, New: res.New, PortBusy: res.PortBusy},
	})
}

// allowNewLease 新建粘性租约的两道限流 (每 IP / 全局)。两道都有余量才同时扣, 不会一道扣了另一道拒。
func (s *server) allowNewLease(ip, id string) bool {
	l := s.limits
	if !l.newPerIP.peek(ip) {
		if _, first := l.newPerIP.allow(ip); first {
			log.Printf("限流: 来源 %s 新建租约过于频繁 (每小时上限), id=%s 回 429", clean(ip, 45), lease.ShortID(id))
		}
		return false
	}
	if ok, first := l.newGlobal.allow(""); !ok {
		if first {
			log.Printf("告警: 全局新建租约达到每小时上限 (可能有人在刷租约), id=%s 回 429", lease.ShortID(id))
		}
		return false
	}
	l.newPerIP.allow(ip)
	return true
}

func writeTooMany(w http.ResponseWriter, msg string) {
	w.Header().Set("Retry-After", "60")
	writeJSON(w, http.StatusTooManyRequests, provisionResp{Error: msg})
}

// provisionLegacy 老客户端: 跟以前一样每次全新随机端口 + 随机凭据 (不记状态), 但端口只从空闲集合里挑。
func (s *server) provisionLegacy(w http.ResponseWriter, meta string, rotate bool) {
	port, err := s.leases.PickEphemeral()
	if err != nil {
		log.Printf("告警: 端口池已满, 老客户端分配失败 %s", meta)
		writeJSON(w, 503, provisionResp{Error: "端口池已满, 请联系管理员"})
		return
	}
	user := "u_" + randToken(5)
	pass := randToken(16)
	code := s.coder.Encode(port, user, pass)

	if rotate {
		meta += " (rotate 忽略)"
	}
	log.Printf("provision: legacy %s -> port=%d", meta, port)
	writeJSON(w, 200, provisionResp{
		OK:   true,
		Code: code,
		Frpc: &frpcParam{
			ServerAddr: s.cfg.FrpServerAddr,
			ServerPort: s.cfg.FrpServerPort,
			Token:      s.cfg.FrpToken,
			RemotePort: port,
			Socks5User: user,
			Socks5Pass: pass,
		},
		Lease: &leaseInfo{Sticky: false, New: true},
	})
}

// checkLicense 返回空字符串表示通过，否则返回错误原因。
func (s *server) checkLicense(license string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	lic, ok := s.licenses[license]
	if !ok {
		return "授权码无效"
	}
	if lic.ExpiresAt > 0 && time.Now().Unix() > lic.ExpiresAt {
		return "授权码已过期"
	}
	return ""
}

func loadServerConfig(path string) (ServerConfig, error) {
	cfg := ServerConfig{Listen: ":8088", PortStart: 16000, PortEnd: 16999, LicensesFile: "licenses.json",
		LeaseSoftTTLDays: 30, LeaseHardTTLDays: 180, PluginListen: "127.0.0.1:8089",
		PluginMode: pluginModeAudit, LegacyQuarantineDays: 30, LegacyReservePorts: -1}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("读取后端配置 %s 失败: %v", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("解析后端配置失败: %v", err)
	}
	if cfg.FrpServerAddr == "" || cfg.FrpToken == "" {
		return cfg, errors.New("后端配置缺少 frpServerAddr / frpToken")
	}
	if cfg.PortStart <= 0 || cfg.PortEnd > 65535 || cfg.PortEnd < cfg.PortStart {
		return cfg, errors.New("portStart/portEnd 非法 (需 0 < portStart <= portEnd <= 65535)")
	}
	if strings.TrimSpace(cfg.ProxyCodeSealPubKey) != "" {
		// 配了却解不开 → 以前会静默退回明文代码 (用户能看到出口明文), 现在直接报错。
		if _, ok := proxycode.ParseSealPubKey(cfg.ProxyCodeSealPubKey); !ok {
			return cfg, errors.New("proxyCodeSealPubKey 不是合法的 base64 32 字节公钥 (不封装请留空)")
		}
	}
	if cfg.LeaseSoftTTLDays <= 0 || cfg.LeaseHardTTLDays < cfg.LeaseSoftTTLDays {
		return cfg, errors.New("leaseSoftTTLDays 必须 > 0 且 leaseHardTTLDays >= leaseSoftTTLDays")
	}
	cfg.PluginMode = strings.ToLower(strings.TrimSpace(cfg.PluginMode))
	switch cfg.PluginMode {
	case "":
		cfg.PluginMode = pluginModeAudit
	case pluginModeAudit, pluginModeEnforce:
	default:
		return cfg, fmt.Errorf("pluginMode %q 非法 (只能是 audit 或 enforce)", cfg.PluginMode)
	}
	if cfg.LegacyQuarantineDays < 0 {
		return cfg, errors.New("legacyQuarantineDays 不能为负 (0 = 关闭)")
	}
	if cfg.LegacyReservePorts < -1 || cfg.LegacyReservePorts > cfg.PortEnd-cfg.PortStart {
		return cfg, errors.New("legacyReservePorts 非法 (-1 = 自动 10%, 0 = 不留, 且必须小于端口池大小)")
	}
	if cfg.StickyOnly {
		cfg.LegacyQuarantineDays, cfg.LegacyReservePorts, cfg.LegacyQuarantineSeedPorts = 0, 0, nil
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return cfg, fmt.Errorf("listen %q 非法: %v", cfg.Listen, err)
	}
	cfgDir := filepath.Dir(path)
	if cfg.LeasesFile == "" {
		cfg.LeasesFile = filepath.Join(cfgDir, "leases.json")
	} else if !filepath.IsAbs(cfg.LeasesFile) {
		cfg.LeasesFile = filepath.Join(cfgDir, cfg.LeasesFile)
	}
	if cfg.PluginListen != "" {
		host, _, err := net.SplitHostPort(cfg.PluginListen)
		if err != nil {
			return cfg, fmt.Errorf("pluginListen %q 非法: %v", cfg.PluginListen, err)
		}
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			log.Printf("警告: pluginListen=%s 不是回环地址, frps 插件接口会暴露到网络上", cfg.PluginListen)
		}
	}
	return cfg, nil
}

func (s *server) loadLicenses() {
	s.licenses = map[string]License{}
	data, err := os.ReadFile(s.cfg.LicensesFile)
	if err != nil {
		log.Printf("警告：授权码文件 %s 读取失败(%v)", s.cfg.LicensesFile, err)
		return
	}
	if err := json.Unmarshal(data, &s.licenses); err != nil {
		log.Fatalf("解析授权码文件失败: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store") // 响应里有凭据
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// clean 日志用: 去掉控制字符并截断, 防止客户端传来的字段伪造日志行。
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return s
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
