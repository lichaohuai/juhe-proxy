package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// captureLogs 把标准 log 输出收进内存, 返回读取函数 (测试结束自动恢复)。
func captureLogs(t *testing.T) func() string {
	t.Helper()
	var buf bytes.Buffer
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
}

// 下面几个结构逐字段照抄 frp v0.53.2 (pkg/plugin/server/types.go NewProxyContent / UserInfo,
// pkg/msg/msg.go NewProxy 的 json tag 与 omitempty), 让测试请求与 frps 真实发出的字节同形。
type frpUserInfo struct {
	User  string            `json:"user"`
	Metas map[string]string `json:"metas"`
	RunID string            `json:"run_id"`
}

type frpNewProxy struct {
	ProxyName          string            `json:"proxy_name,omitempty"`
	ProxyType          string            `json:"proxy_type,omitempty"`
	UseEncryption      bool              `json:"use_encryption,omitempty"`
	UseCompression     bool              `json:"use_compression,omitempty"`
	BandwidthLimit     string            `json:"bandwidth_limit,omitempty"`
	BandwidthLimitMode string            `json:"bandwidth_limit_mode,omitempty"`
	Group              string            `json:"group,omitempty"`
	GroupKey           string            `json:"group_key,omitempty"`
	Metas              map[string]string `json:"metas,omitempty"`
	RemotePort         int               `json:"remote_port,omitempty"`
	CustomDomains      []string          `json:"custom_domains,omitempty"`
	SubDomain          string            `json:"subdomain,omitempty"`
	Multiplexer        string            `json:"multiplexer,omitempty"`
}

type frpNewProxyContent struct {
	User frpUserInfo `json:"user"`
	frpNewProxy
}

type frpRequest struct {
	Version string `json:"version"`
	Op      string `json:"op"`
	Content any    `json:"content"`
}

func newProxyBody(typ string, port int, metas map[string]string) []byte {
	b, _ := json.Marshal(frpRequest{Version: "0.1.0", Op: "NewProxy", Content: frpNewProxyContent{
		User: frpUserInfo{RunID: "8f1c2a7b9e3d4c21"},
		frpNewProxy: frpNewProxy{ProxyName: "wxbot-socks5-" + strconv.Itoa(port), ProxyType: typ, Metas: metas,
			RemotePort: port, BandwidthLimitMode: "client"},
	}})
	return b
}

type pluginResult struct {
	status int
	resp   pluginResponse
	raw    map[string]any
}

func (h *harness) pluginAt(t *testing.T, base string, body []byte) pluginResult {
	t.Helper()
	// 与 frps 一致: POST {addr}{path}?version=0.1.0&op=NewProxy, 带 X-Frp-Reqid
	op := "NewProxy"
	var probe frpRequest
	if json.Unmarshal(body, &probe) == nil && probe.Op != "" {
		op = probe.Op
	}
	rq, _ := http.NewRequest("POST", base+pluginPath+"?op="+op+"&version=0.1.0", bytes.NewReader(body))
	rq.Header.Set("Content-Type", "application/json")
	rq.Header.Set("X-Frp-Reqid", "reqid-test")
	resp, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var r pluginResult
	r.status = resp.StatusCode
	if resp.StatusCode == 200 {
		if err := json.Unmarshal(b, &r.resp); err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal(b, &r.raw)
	}
	return r
}

func (h *harness) plugin(t *testing.T, body []byte) pluginResult {
	t.Helper()
	return h.pluginAt(t, h.plug.URL, body)
}

func mustAllow(t *testing.T, r pluginResult, what string) {
	t.Helper()
	if r.status != 200 || r.resp.Reject || !r.resp.Unchange {
		t.Fatalf("%s: want allow, got HTTP %d reject=%v reason=%q", what, r.status, r.resp.Reject, r.resp.RejectReason)
	}
	if _, ok := r.raw["reject"]; !ok {
		t.Fatalf("%s: response must carry an explicit reject field", what)
	}
}

func mustReject(t *testing.T, r pluginResult, what, wantInReason string) {
	t.Helper()
	if r.status != 200 || !r.resp.Reject {
		t.Fatalf("%s: want reject, got HTTP %d reject=%v", what, r.status, r.resp.Reject)
	}
	// 老客户端见到 "port already used" 会自动换端口重试
	if !strings.HasPrefix(r.resp.RejectReason, "port already used") || !strings.Contains(r.resp.RejectReason, wantInReason) {
		t.Fatalf("%s: reason %q", what, r.resp.RejectReason)
	}
}

func TestPluginLegacyPortAllowed(t *testing.T) {
	h := newHarness(t)
	_, _ = h.provision(req(newInstallID(t))) // 有租约存在, 但老客户端的端口不受影响
	_, legacy := h.provision(map[string]any{"client": "425fd6813423"})
	mustAllow(t, h.plugin(t, newProxyBody("tcp", legacy.Frpc.RemotePort, nil)), "legacy port, no metas")
	mustAllow(t, h.plugin(t, newProxyBody("tcp", legacy.Frpc.RemotePort, map[string]string{"lease": "junk"})), "legacy port, junk metas")
	mustAllow(t, h.plugin(t, newProxyBody("tcp", 16999, nil)), "unleased port outside pool")
	// 老客户端 frpc 0.68.1 + 旧 TOML 模板实抓的请求体 (原样字节)
	captured := []byte(`{"version":"0.1.0","op":"NewProxy","content":{"user":{"user":"","metas":null,"run_id":"a6bb4f6752285b64"},` +
		`"proxy_name":"wxbot-socks5-` + strconv.Itoa(legacy.Frpc.RemotePort) + `","proxy_type":"tcp","remote_port":` +
		strconv.Itoa(legacy.Frpc.RemotePort) + `}}`)
	mustAllow(t, h.plugin(t, captured), "captured old-client body")
}

func TestPluginStickyPort(t *testing.T) {
	h := newHarness(t)
	_, r := h.provision(req(newInstallID(t)))
	port, tok := r.Frpc.RemotePort, r.Frpc.LeaseToken

	mustAllow(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": tok})), "right token")
	mustAllow(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": tok, "other": "x"})), "right token + other metas")

	missing := h.plugin(t, newProxyBody("tcp", port, nil))
	mustReject(t, missing, "missing token", "missing lease token")
	mustReject(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"other": tok})), "token under wrong key", "missing lease token")
	wrong := h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": strings.Repeat("0", 32)}))
	mustReject(t, wrong, "wrong token", "lease token mismatch")
	mustReject(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": strings.ToUpper(tok)})), "case-changed token", "mismatch")
	mustReject(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": tok[:31]})), "truncated token", "mismatch")
	mustReject(t, h.plugin(t, newProxyBody("TCP", port, nil)), "uppercase type", "not allowed")
	for _, rr := range []pluginResult{missing, wrong} {
		if strings.Contains(rr.resp.RejectReason, tok) {
			t.Fatal("reject reason must not leak the token")
		}
	}
	// enforce: 非 tcp 一律拒; 落在租约端口上的拒绝原因也以 "port already used" 开头
	for _, typ := range []string{"udp", "http", "https", "stcp", "xtcp", "sudp", "tcpmux"} {
		mustReject(t, h.plugin(t, newProxyBody(typ, port, map[string]string{"lease": tok})), "non-tcp "+typ, "not allowed")
	}
}

func TestPluginFollowsRotateAndRestart(t *testing.T) {
	h := newHarness(t)
	id := newInstallID(t)
	_, r1 := h.provision(req(id))
	oldPort, tok := r1.Frpc.RemotePort, r1.Frpc.LeaseToken
	h.setBusy(oldPort, true)
	rot := req(id)
	rot["rotate"] = true
	_, r2 := h.provision(rot)
	newPort := r2.Frpc.RemotePort
	if newPort == oldPort || r2.Frpc.LeaseToken == tok {
		t.Fatal("rotate precondition: new port + fresh token")
	}
	mustReject(t, h.plugin(t, newProxyBody("tcp", newPort, map[string]string{"lease": tok})), "new port with the pre-rotate token", "mismatch")
	tok = r2.Frpc.LeaseToken
	mustAllow(t, h.plugin(t, newProxyBody("tcp", oldPort, nil)), "old port after rotate is free")
	mustReject(t, h.plugin(t, newProxyBody("tcp", newPort, nil)), "new port after rotate", "missing lease token")
	mustAllow(t, h.plugin(t, newProxyBody("tcp", newPort, map[string]string{"lease": tok})), "new port with token")

	h.start() // provisiond 重启: 快照从文件重建, 保护不丢
	mustReject(t, h.plugin(t, newProxyBody("tcp", newPort, nil)), "after restart", "missing lease token")
	mustAllow(t, h.plugin(t, newProxyBody("tcp", newPort, map[string]string{"lease": tok})), "after restart with token")
}

func TestPluginProtocolEdges(t *testing.T) {
	h := newHarness(t)
	_, r := h.provision(req(newInstallID(t)))

	// 其它 op (误配时) 一律放行不改
	login, _ := json.Marshal(frpRequest{Version: "0.1.0", Op: "Login", Content: map[string]any{"user": "x"}})
	mustAllow(t, h.plugin(t, login), "Login op")
	ping, _ := json.Marshal(frpRequest{Version: "0.1.0", Op: "Ping", Content: map[string]any{}})
	mustAllow(t, h.plugin(t, ping), "Ping op")

	// body 里没写 op 时按 query 的 op 判定 (frps 两处都会带)
	noOp, _ := json.Marshal(map[string]any{"version": "0.1.0", "content": frpNewProxyContent{
		frpNewProxy: frpNewProxy{ProxyType: "tcp", RemotePort: r.Frpc.RemotePort}}})
	mustReject(t, h.plugin(t, noOp), "op only in query", "missing lease token")

	// 解不开的请求: enforce 下拒 (但仍是 200 JSON, 见 TestPluginEveryResponseIs200JSONUnchange)
	if res := h.plugin(t, []byte("{not json")); res.status != 200 || !res.resp.Reject || !res.resp.Unchange {
		t.Fatalf("malformed body: HTTP %d reject=%v", res.status, res.resp.Reject)
	}
	bad, _ := json.Marshal(map[string]any{"version": "0.1.0", "op": "NewProxy", "content": map[string]any{"remote_port": "x"}})
	if res := h.plugin(t, bad); res.status != 200 || !res.resp.Reject || !res.resp.Unchange {
		t.Fatalf("malformed content: HTTP %d reject=%v", res.status, res.resp.Reject)
	}
}

// 3b: enforce 下拒掉老客户端从不会发的形态; 老客户端形态照常放行。
func TestPluginEnforceRejectsNonClientShapes(t *testing.T) {
	h := newHarness(t)
	_, r := h.provision(req(newInstallID(t)))
	port, tok := r.Frpc.RemotePort, r.Frpc.LeaseToken
	free := 16048
	if free == port {
		free = 16047
	}
	named := func(name, typ string, p int, metas map[string]string) []byte {
		b, _ := json.Marshal(frpRequest{Version: "0.1.0", Op: "NewProxy", Content: frpNewProxyContent{
			User:        frpUserInfo{RunID: "8f1c2a7b9e3d4c21"},
			frpNewProxy: frpNewProxy{ProxyName: name, ProxyType: typ, Metas: metas, RemotePort: p}}})
		return b
	}
	mustAllow(t, h.plugin(t, newProxyBody("tcp", free, nil)), "legacy shape on a free port")
	mustAllow(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": tok})), "owner shape")

	r0 := h.plugin(t, newProxyBody("tcp", 0, nil))
	mustRejectReason(t, r0, "remote_port 0", "remote_port 0 not allowed", false)
	mustRejectReason(t, h.plugin(t, named("wxbot-socks5-"+strconv.Itoa(port), "tcp", free, nil)),
		"someone else's proxy name on a free port", "proxy name", false)
	mustRejectReason(t, h.plugin(t, named("anything", "tcp", free, nil)), "arbitrary name", "proxy name", false)
	mustRejectReason(t, h.plugin(t, named("anything", "tcp", port, map[string]string{"lease": tok})),
		"wrong name on own leased port", "proxy name", true)
	for _, typ := range []string{"udp", "http", "https", "stcp", "xtcp", "sudp", "tcpmux", ""} {
		mustRejectReason(t, h.plugin(t, newProxyBody(typ, free, nil)), "type "+typ+" on a free port", "not allowed", false)
	}
	mustRejectReason(t, h.plugin(t, named("", "http", 0, nil)), "vhost proxy without port", "not allowed", false)
}

// mustRejectReason: enforce 拒绝, reason 含 want; onLease=true 时必须以 "port already used" 开头。
func mustRejectReason(t *testing.T, r pluginResult, what, want string, onLease bool) {
	t.Helper()
	if r.status != 200 || !r.resp.Reject || !r.resp.Unchange {
		t.Fatalf("%s: want reject, got HTTP %d reject=%v", what, r.status, r.resp.Reject)
	}
	if !strings.Contains(r.resp.RejectReason, want) {
		t.Fatalf("%s: reason %q", what, r.resp.RejectReason)
	}
	if onLease != strings.HasPrefix(r.resp.RejectReason, "port already used") {
		t.Fatalf("%s: prefix rule broken: %q", what, r.resp.RejectReason)
	}
}

// 3a: audit(默认) 下照常计算判定, 要拒的只记日志, 一律放行; 日志不含令牌。
func TestPluginAuditAlwaysAllows(t *testing.T) {
	logs := captureLogs(t)
	h := newHarness(t)
	h.cfg.PluginMode = "" // 未配置 = audit
	h.start()
	if h.s.enforce {
		t.Fatal("empty pluginMode must mean audit")
	}
	_, r := h.provision(req(newInstallID(t)))
	port, tok := r.Frpc.RemotePort, r.Frpc.LeaseToken
	for name, body := range map[string][]byte{
		"missing token":  newProxyBody("tcp", port, nil),
		"wrong token":    newProxyBody("tcp", port, map[string]string{"lease": strings.Repeat("0", 32)}),
		"remote_port 0":  newProxyBody("tcp", 0, nil),
		"udp":            newProxyBody("udp", port, nil),
		"malformed body": []byte("{not json"),
	} {
		mustAllow(t, h.plugin(t, body), "audit "+name)
	}
	mustAllow(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": tok})), "audit owner")
	out := logs()
	if n := strings.Count(out, "frps 插件[audit]: 将拒绝"); n != 5 {
		t.Fatalf("want 5 would-reject lines, got %d", n)
	}
	if !strings.Contains(out, "frps 插件[audit]: 放行") {
		t.Fatal("audit must log allowed decisions too")
	}
	if strings.Contains(out, tok) || strings.Contains(out, r.Frpc.Socks5Pass) {
		t.Fatal("secrets leaked into plugin logs")
	}
}

// 3e: 任何响应 (放行 / 拒绝 / audit / 解析失败 / 未知 op / 方法或路径不对 / 超大 body) 都是 HTTP 200 JSON 且带 "unchange":true。
func TestPluginEveryResponseIs200JSONUnchange(t *testing.T) {
	for _, mode := range []string{pluginModeAudit, pluginModeEnforce} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			h.cfg.PluginMode = mode
			h.start()
			_, r := h.provision(req(newInstallID(t)))
			_, legacy := h.provision(map[string]any{"client": "425fd6813423"})
			port, tok := r.Frpc.RemotePort, r.Frpc.LeaseToken
			login, _ := json.Marshal(frpRequest{Version: "0.1.0", Op: "Login", Content: map[string]any{"user": "x"}})
			unknown, _ := json.Marshal(frpRequest{Version: "0.1.0", Op: "SomethingNew", Content: map[string]any{}})
			badContent, _ := json.Marshal(map[string]any{"version": "0.1.0", "op": "NewProxy", "content": map[string]any{"remote_port": "x"}})
			big := append([]byte(`{"version":"0.1.0","op":"NewProxy","content":{"proxy_name":"`), bytes.Repeat([]byte("a"), pluginBodyLimit+10)...)
			big = append(big, []byte(`"}}`)...)
			type tc struct {
				name, method, path string
				body               []byte
			}
			cases := []tc{
				{"allow legacy", "POST", pluginPath, newProxyBody("tcp", legacy.Frpc.RemotePort, nil)},
				{"allow owner", "POST", pluginPath, newProxyBody("tcp", port, map[string]string{"lease": tok})},
				{"reject missing token", "POST", pluginPath, newProxyBody("tcp", port, nil)},
				{"reject port 0", "POST", pluginPath, newProxyBody("tcp", 0, nil)},
				{"reject udp", "POST", pluginPath, newProxyBody("udp", port, nil)},
				{"malformed body", "POST", pluginPath, []byte("{not json")},
				{"empty body", "POST", pluginPath, nil},
				{"malformed content", "POST", pluginPath, badContent},
				{"oversized body", "POST", pluginPath, big},
				{"login op", "POST", pluginPath, login},
				{"unknown op", "POST", pluginPath, unknown},
				{"GET", "GET", pluginPath, nil},
				{"wrong path", "POST", "/handler", newProxyBody("tcp", port, nil)},
			}
			for _, c := range cases {
				rq, _ := http.NewRequest(c.method, h.plug.URL+c.path+"?version=0.1.0&op=NewProxy", bytes.NewReader(c.body))
				rq.Header.Set("Content-Type", "application/json")
				resp, err := http.DefaultClient.Do(rq)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
					t.Fatalf("%s: HTTP %d content-type %q", c.name, resp.StatusCode, resp.Header.Get("Content-Type"))
				}
				var raw map[string]any
				if err := json.Unmarshal(b, &raw); err != nil {
					t.Fatalf("%s: body is not JSON: %v", c.name, err)
				}
				if raw["unchange"] != true {
					t.Fatalf("%s: missing \"unchange\":true in %s", c.name, b)
				}
				rej, ok := raw["reject"].(bool)
				if !ok {
					t.Fatalf("%s: missing explicit reject field", c.name)
				}
				if mode == pluginModeAudit && rej {
					t.Fatalf("%s: audit mode must never reject", c.name)
				}
				if strings.Contains(string(b), tok) {
					t.Fatalf("%s: token leaked into the response", c.name)
				}
			}
		})
	}
}

func TestPluginListenerLoopback(t *testing.T) {
	h := newHarness(t)
	_, r := h.provision(req(newInstallID(t)))
	addr, err := h.s.startPluginListener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + addr.String()
	mustReject(t, h.pluginAt(t, base, newProxyBody("tcp", r.Frpc.RemotePort, nil)), "real listener", "missing lease token")
	mustAllow(t, h.pluginAt(t, base, newProxyBody("tcp", r.Frpc.RemotePort, map[string]string{"lease": r.Frpc.LeaseToken})), "real listener")
}
