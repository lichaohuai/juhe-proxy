package main

// frps NewProxy 端口归属插件 (frp v0.53.2 server httpPlugins 协议)。
//
// frps.toml 里这样挂 (provisiond 与 frps 同机, 插件口只听回环):
//
//	[[httpPlugins]]
//	name = "wxbot-lease"
//	addr = "127.0.0.1:8089"
//	path = "/frps/handler"
//	ops = ["NewProxy"]
//
// 协议 (pkg/plugin/server/http.go, types.go):
//   - frps POST {addr}{path}?version=0.1.0&op=NewProxy, body = {"version","op","content"},
//     content = NewProxyContent{user:{user,metas,run_id}} + 内嵌 msg.NewProxy
//     (proxy_name / proxy_type / metas / remote_port ...)。
//   - 回 HTTP 200 + {"reject":bool,"reject_reason":string,"unchange":true}; 我们从不改写内容。
//
// 判定 (pluginMode=enforce 时真拒; 默认 audit 只记「将拒绝」日志, 一律放行):
//   - proxy_type 不是 "tcp"                         → 拒 (wxbot-proxy 新老客户端都只用 tcp);
//   - remote_port == 0 (让 frps 随机挑)              → 拒 (否则拿着共享 token 就能随机占池端口, 含离线客户的租约端口);
//   - remote_port 属于某条粘性租约, 但 metas["lease"] 不等于该租约的 leaseToken(含缺失) → 拒;
//   - proxy_name != "wxbot-socks5-<remote_port>"      → 拒 (frps 先查重名再绑端口, 否则可以拿别人的代理名占位)。
// 老客户端 (外置 frpc 0.68.1, 旧 TOML 模板) 永远是 tcp + 固定端口 + 标准代理名 + 非租约端口 → 两种模式下都放行。
//
// ★ 每一个响应都是 HTTP 200 + JSON + "unchange":true (含请求解析失败 / 未知 op / 走错路径):
//   frps 对非 200 / 解不开的 JSON 一律当「插件出错」拒绝注册; 缺 "unchange":true 时 frps 会用空内容顶替
//   原请求, 注册出一个无名 tcp 代理 (frpc 报 proxy [] not found)。
//
// 拒绝原因只要涉及租约端口, 一律以 "port already used" 开头: 老 juhe-proxy 客户端(app.go StartProxy)见到
// 这个串会当成端口撞车, 自动重新申请一个随机端口 (最多 3 次)。
//
// ★ 插件不可达 / 超时时 frps 怎么办 (已在 frp v0.53.2 源码核实):
//   - pkg/plugin/server/manager.go:102-134 Manager.NewProxy: 插件请求任何错误(连不上、非 200、JSON 解不开)
//     都直接返回 "send NewProxy request to plugin error" → server/control.go:385-398 handleNewProxy 回
//     NewProxyResp.Error, 该代理【不注册】= 失败即拒绝 (fail-closed), 老客户端也一样。
//   - pkg/plugin/server/http.go:49 用的是 &http.Client{} (无超时), manager.go:117 的 ctx 是 Background;
//     而 handleNewProxy 在该客户端控制连接的读循环里同步执行 (pkg/msg/handler.go:64-73, control.go:364)。
//     所以插件【必须秒回】: 慢了会卡住那个客户端的控制连接。这里只做一次内存查表 (lease.Store.TokenForPort,
//     原子快照, 不拿锁、不碰磁盘)。
//   - 只影响【新注册】: 已在线的代理不受 provisiond 重启影响 (插件只挂在 NewProxy 上)。
//   - frpc 被拒/出错后会自己每 30s 重发 NewProxy (client/proxy/proxy_wrapper.go:48,198 startErrTimeout;
//     0.68.1 同样逻辑)。provisiond 重启 (systemd RestartSec=3) 期间:
//       · 已经在跑、恰好此刻断线重连的隧道 (新老客户端都算): frpc 30s 后自动重发, 自愈;
//       · ★老客户端的【首次启动】恰好落在「领完参数 → frpc 注册」这 0.5-3s 里: frpc 第一行输出就是
//         `start error: send NewProxy request to plugin error`, 老 app (只看第一条状态行) 会当成失败并杀掉 frpc,
//         界面报错, 用户要再点一次「启动」—— 不会自愈 (审查 COMPAT-2, Linux e2e 场景 G 实测)。
//     所以: provisiond 的重启 (含 audit→enforce 切换) 放在低峰 (凌晨), 重启前先 `provisiond -check`;
//     监听口绑不上 / 租约库坏了都不退出进程 (见 main.go), 把「插件不在」的时间压到最短。
//   - frps 只在启动时加载 httpPlugins (server/service.go:179-181): 挂上/摘掉插件都要重启 frps, 重启会断开
//     全部隧道 (frpc 会自动重连)。provisiond 务必先上线且插件口可用, 再给 frps 挂插件。
//   - 拒绝原因能否传到客户端取决于 frps detailedErrorsToClient (默认 true, pkg/config/v1/server.go:119)。

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"juheproxy/internal/lease"
)

const (
	pluginPath      = "/frps/handler"
	pluginOpNew     = "NewProxy"
	leaseMetaKey    = "lease" // v1 ProxyBaseConfig.Metadatas["lease"] → msg.NewProxy.Metas["lease"]
	pluginBodyLimit = 256 << 10
	// rejectPrefix 老客户端 (app.go) 见到它会重新申请端口; 涉及租约端口的拒绝原因都以它开头。
	rejectPrefix = "port already used"
)

type pluginRequest struct {
	Version string          `json:"version"`
	Op      string          `json:"op"`
	Content json.RawMessage `json:"content"`
}

type newProxyContent struct {
	User struct {
		User  string `json:"user"`
		RunID string `json:"run_id"`
	} `json:"user"`
	ProxyName  string            `json:"proxy_name"`
	ProxyType  string            `json:"proxy_type"`
	RemotePort int               `json:"remote_port"`
	Metas      map[string]string `json:"metas"`
}

type pluginResponse struct {
	Reject       bool   `json:"reject"`
	RejectReason string `json:"reject_reason,omitempty"`
	Unchange     bool   `json:"unchange"`
}

func (s *server) pluginMux() *http.ServeMux {
	mux := http.NewServeMux()
	// 挂在 "/": frps.toml 里 path 写错也照样回 200 JSON (而不是 404 → frps 拒绝所有新注册), 并打日志提醒。
	mux.HandleFunc("/", s.handleFrpsPlugin)
	return mux
}

// startPluginListener 单独起一个监听 (默认 127.0.0.1:8089), 不挂在公网 :8088 上。只绑一次 (测试用);
// provisiond 本身用 serveForever (绑不上 / 意外退出都会重试, 不退出进程)。
func (s *server) startPluginListener(addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           s.pluginMux(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.plugin.set(true, ln.Addr().String(), nil)
	log.Printf("frps NewProxy 插件监听 %s%s", ln.Addr(), pluginPath)
	go func() {
		err := srv.Serve(ln)
		s.plugin.set(false, addr, err)
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("错误: frps 插件监听退出: %v", err)
		}
	}()
	return ln.Addr(), nil
}

func (s *server) pluginModeName() string {
	if s.enforce {
		return pluginModeEnforce
	}
	return pluginModeAudit
}

func (s *server) handleFrpsPlugin(w http.ResponseWriter, r *http.Request) {
	reqid := clean(r.Header.Get("X-Frp-Reqid"), 32)
	if r.URL.Path != pluginPath {
		log.Printf("frps 插件: 注意 请求路径 %q 不是 %s (检查 frps.toml httpPlugins.path), 照常处理", clean(r.URL.Path, 64), pluginPath)
	}
	if r.Method != http.MethodPost {
		s.finishPlugin(w, "reqid="+reqid, false, "bad plugin request: method "+clean(r.Method, 12))
		return
	}
	var req pluginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, pluginBodyLimit)).Decode(&req); err != nil {
		// 请求只可能来自本机 frps (内容是 frps 自己序列化的), 解不开 = 版本不对/被人乱打。
		s.finishPlugin(w, fmt.Sprintf("reqid=%s 请求解析失败(%s)", reqid, clean(err.Error(), 120)), false, "bad plugin request")
		return
	}
	op := req.Op
	if op == "" {
		op = r.URL.Query().Get("op")
	}
	if op != pluginOpNew { // 只管 NewProxy; 其它 op (若误配) 一律放行不改
		log.Printf("frps 插件: 非 NewProxy 请求 op=%q reqid=%s, 放行 (frps.toml 里 ops 应只配 NewProxy)", clean(op, 24), reqid)
		writePlugin(w, pluginResponse{Unchange: true})
		return
	}
	var c newProxyContent
	if err := json.Unmarshal(req.Content, &c); err != nil {
		s.finishPlugin(w, fmt.Sprintf("reqid=%s NewProxy 内容解析失败(%s)", reqid, clean(err.Error(), 120)), false, "bad plugin request")
		return
	}
	allow, leased, reason := s.checkNewProxy(c)
	what := fmt.Sprintf("proxy=%q type=%q port=%d leased=%v run=%s reqid=%s", clean(c.ProxyName, 64),
		clean(c.ProxyType, 16), c.RemotePort, leased, clean(lease.ShortID(c.User.RunID), 8), reqid)
	s.finishPlugin(w, what, allow, reason)
}

// finishPlugin 统一出口: 永远 HTTP 200 + JSON + "unchange":true。
// audit 模式: 要拒的只记「将拒绝」日志, 回放行。日志与 reason 都不含令牌/口令。
func (s *server) finishPlugin(w http.ResponseWriter, what string, allow bool, reason string) {
	switch {
	case allow:
		log.Printf("frps 插件[%s]: 放行 %s", s.pluginModeName(), what)
		writePlugin(w, pluginResponse{Unchange: true})
	case !s.enforce:
		log.Printf("frps 插件[audit]: 将拒绝(审计模式, 已放行) %s: %s", what, reason)
		writePlugin(w, pluginResponse{Unchange: true})
	default:
		log.Printf("frps 插件[enforce]: 拒绝 %s: %s", what, reason)
		writePlugin(w, pluginResponse{Reject: true, RejectReason: reason, Unchange: true})
	}
}

// checkNewProxy 纯内存判定 (不拿锁、不碰磁盘)。reason 会经 frps 原样回给 frpc, 不能含令牌。
// leased = remote_port 属于某条粘性租约 (此时 reason 必以 "port already used" 开头)。
// 降级模式 (租约库打不开) 下没有租约信息: 不做租约校验 (= 没有插件时的旧行为), 其余形态检查照常。
func (s *server) checkNewProxy(c newProxyContent) (allow, leased bool, reason string) {
	port := c.RemotePort
	var tok string
	if port > 0 && s.leases != nil {
		tok, leased = s.leases.TokenForPort(port)
	}
	switch {
	case c.ProxyType != "tcp":
		reason = fmt.Sprintf("proxy type %q not allowed (wxbot-proxy only registers tcp proxies)", clean(c.ProxyType, 16))
	case port <= 0:
		reason = "remote_port 0 not allowed (wxbot-proxy always registers a fixed port)"
	case s.cfg.StickyOnly && s.leases != nil && !leased:
		// 这台 frps 只给有租约的新客户端用。原因里别带 "port already used" / "port not allowed":
		// 新客户端见到别的拒绝原因会在重连超时后重新发码 (拿回自己的租约), 不会误进「端口被占, 等释放」或「换端口」。
		// 降级模式 (租约库打不开) 下不做这项, 与没有插件时一样放行, 免得已在线的客户端断线后全部连不回来。
		reason = fmt.Sprintf("port %d has no wxbot-proxy lease on this server (re-provision required)", port)
	case leased && c.Metas[leaseMetaKey] == "":
		reason = fmt.Sprintf("port already used: port %d is leased to another wxbot-proxy client (missing lease token)", port)
	case leased && subtle.ConstantTimeCompare([]byte(c.Metas[leaseMetaKey]), []byte(tok)) != 1:
		reason = fmt.Sprintf("port already used: port %d is leased to another wxbot-proxy client (lease token mismatch)", port)
	case c.ProxyName != proxyNameFor(port):
		reason = fmt.Sprintf("proxy name %q not allowed for port %d (want %s)", clean(c.ProxyName, 64), port, proxyNameFor(port))
	default:
		return true, leased, ""
	}
	if leased && !strings.HasPrefix(reason, rejectPrefix) {
		reason = rejectPrefix + ": " + reason
	}
	return false, leased, reason
}

// proxyNameFor 与客户端 (旧 TOML 模板 / internal/proxy.proxyName) 一致的代理名。
func proxyNameFor(port int) string { return "wxbot-socks5-" + strconv.Itoa(port) }

func writePlugin(w http.ResponseWriter, v pluginResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}
