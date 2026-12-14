package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"juheproxy/internal/proxycode"
)

const testFrpToken = "test-frp-token-not-real"

type harness struct {
	t    *testing.T
	cfg  ServerConfig
	priv *[32]byte
	pub  *[32]byte
	mu   sync.Mutex
	busy map[int]bool
	now  time.Time
	s    *server
	api  *httptest.Server
	plug *httptest.Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, priv: priv, pub: pub, busy: map[int]bool{}, now: time.Unix(1_800_000_000, 0)}
	h.cfg = ServerConfig{
		Listen: "127.0.0.1:0", FrpServerAddr: "203.0.113.10", FrpServerPort: 7000, FrpToken: testFrpToken,
		PortStart: 16000, PortEnd: 16049, ReservedPorts: []int{16037},
		LeaseSoftTTLDays: 30, LeaseHardTTLDays: 180, LegacyQuarantineDays: 30,
		LegacyReservePorts:  -1,                               // 与默认配置一致: 自动 10% (本池 49 个可分配 → 留 4 个)
		RateLimit:           &RateLimitConfig{Disabled: true}, // 限流有专门用例; 其余用例都从 127.0.0.1 连发
		PluginMode:          pluginModeEnforce,                // 插件用例默认按 enforce 断言; audit 另有专门用例
		LeasesFile:          filepath.Join(t.TempDir(), "leases.json"),
		ProxyCodeSealPubKey: base64.StdEncoding.EncodeToString(pub[:]),
	}
	h.start()
	return h
}

// start (重新)起一个 server —— 用同一份配置/租约文件模拟进程重启。
func (h *harness) start() {
	h.t.Helper()
	h.stop()
	s, err := newServer(h.cfg, func() map[int]bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		m := map[int]bool{}
		for k, v := range h.busy {
			m[k] = v
		}
		return m
	}, func() time.Time {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.now
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.s = s
	h.api = httptest.NewServer(s.publicMux())
	h.plug = httptest.NewServer(s.pluginMux())
	h.t.Cleanup(h.stop)
}

func (h *harness) stop() {
	if h.api != nil {
		h.api.Close()
		h.plug.Close()
		h.api, h.plug = nil, nil
	}
}

func (h *harness) setBusy(p int, v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v {
		h.busy[p] = true
	} else {
		delete(h.busy, p)
	}
}

type wireResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	Code  string `json:"code"`
	Frpc  *struct {
		ServerAddr string `json:"serverAddr"`
		ServerPort int    `json:"serverPort"`
		Token      string `json:"token"`
		RemotePort int    `json:"remotePort"`
		Socks5User string `json:"socks5User"`
		Socks5Pass string `json:"socks5Pass"`
		LeaseToken string `json:"leaseToken"`
	} `json:"frpc"`
	Lease *struct {
		Sticky   bool `json:"sticky"`
		New      bool `json:"new"`
		PortBusy bool `json:"portBusy"`
	} `json:"lease"`
	raw map[string]any
}

func (h *harness) provision(body any) (int, wireResp) {
	h.t.Helper()
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	resp, err := http.Post(h.api.URL+"/api/provision", "application/json", rd)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var wr wireResp
	if err := json.Unmarshal(b, &wr); err != nil {
		h.t.Fatalf("bad json (HTTP %d)", resp.StatusCode)
	}
	_ = json.Unmarshal(b, &wr.raw)
	return resp.StatusCode, wr
}

// openCode 用网关私钥解开代码, 断言里面就是下发的 socks5 参数。
func (h *harness) openCode(code string) proxycode.Payload {
	h.t.Helper()
	if !strings.HasPrefix(code, proxycode.SealedPrefix) {
		h.t.Fatal("code not sealed")
	}
	sealed, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, proxycode.SealedPrefix))
	if err != nil {
		h.t.Fatal(err)
	}
	plain, ok := box.OpenAnonymous(nil, sealed, h.pub, h.priv)
	if !ok {
		h.t.Fatal("code does not open with the gateway key")
	}
	p, err := proxycode.Decode(base64.StdEncoding.EncodeToString(plain))
	if err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *harness) checkOK(status int, r wireResp) {
	h.t.Helper()
	if status != 200 || !r.OK || r.Frpc == nil || r.Lease == nil || r.Code == "" {
		h.t.Fatalf("provision failed: HTTP %d ok=%v err=%q", status, r.OK, r.Error)
	}
	f := r.Frpc
	if f.ServerAddr != h.cfg.FrpServerAddr || f.ServerPort != h.cfg.FrpServerPort || f.Token != testFrpToken {
		h.t.Fatal("frp server params wrong")
	}
	p := h.openCode(r.Code)
	if p.Host != h.cfg.FrpServerAddr || p.Port != f.RemotePort || p.User != f.Socks5User || p.Pass != f.Socks5Pass {
		h.t.Fatal("code payload does not match frpc params")
	}
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func newInstallID(t *testing.T) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", b)
}

func req(installID string) map[string]any {
	return map[string]any{"license": "", "client": "425fd6813423", "installId": installID,
		"rotate": false, "clientVersion": "2.0.0", "os": "windows", "arch": "amd64"}
}

func TestStickySameInstallIDTwice(t *testing.T) {
	h := newHarness(t)
	id := newInstallID(t)
	st1, r1 := h.provision(req(id))
	h.checkOK(st1, r1)
	if !r1.Lease.Sticky || !r1.Lease.New || r1.Lease.PortBusy {
		t.Fatalf("first issue lease=%+v", *r1.Lease)
	}
	if !hex32.MatchString(r1.Frpc.LeaseToken) {
		t.Fatal("leaseToken must be 32 hex")
	}
	// 同一 id 的 UUID 写法 (大写带横线) 也命中同一租约
	uuid := strings.ToUpper(id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:])
	for _, form := range []string{id, uuid} {
		st2, r2 := h.provision(req(form))
		h.checkOK(st2, r2)
		if r2.Lease.New || !r2.Lease.Sticky {
			t.Fatalf("second issue lease=%+v", *r2.Lease)
		}
		if r2.Frpc.RemotePort != r1.Frpc.RemotePort || r2.Frpc.Socks5User != r1.Frpc.Socks5User ||
			r2.Frpc.Socks5Pass != r1.Frpc.Socks5Pass || r2.Frpc.LeaseToken != r1.Frpc.LeaseToken {
			t.Fatal("same installId must get the same port/creds/token")
		}
		if r2.Code != r1.Code {
			t.Fatal("same installId must get a byte-identical code")
		}
	}
	// 另一台机器: 不同端口/凭据/令牌
	st3, r3 := h.provision(req(newInstallID(t)))
	h.checkOK(st3, r3)
	if r3.Frpc.RemotePort == r1.Frpc.RemotePort || r3.Frpc.LeaseToken == r1.Frpc.LeaseToken || r3.Frpc.Socks5Pass == r1.Frpc.Socks5Pass {
		t.Fatal("different installIds must not share a lease")
	}
}

func TestWireContractKeys(t *testing.T) {
	h := newHarness(t)
	for _, body := range []any{req(newInstallID(t)), map[string]any{"client": "425fd6813423"}} {
		_, r := h.provision(body)
		for _, k := range []string{"ok", "code", "frpc", "lease"} {
			if _, ok := r.raw[k]; !ok {
				t.Fatalf("missing key %q", k)
			}
		}
		frpc := r.raw["frpc"].(map[string]any)
		for _, k := range []string{"serverAddr", "serverPort", "token", "remotePort", "socks5User", "socks5Pass", "leaseToken"} {
			if _, ok := frpc[k]; !ok {
				t.Fatalf("missing frpc key %q", k)
			}
		}
		ls := r.raw["lease"].(map[string]any)
		for _, k := range []string{"sticky", "new", "portBusy"} {
			if _, ok := ls[k]; !ok {
				t.Fatalf("missing lease key %q", k)
			}
		}
	}
}

func TestRestartPersistence(t *testing.T) {
	h := newHarness(t)
	id := newInstallID(t)
	_, r1 := h.provision(req(id))
	h.start() // provisiond 重启
	st, r2 := h.provision(req(id))
	h.checkOK(st, r2)
	if r2.Code != r1.Code || r2.Frpc.RemotePort != r1.Frpc.RemotePort || r2.Frpc.LeaseToken != r1.Frpc.LeaseToken ||
		r2.Frpc.Socks5Pass != r1.Frpc.Socks5Pass || r2.Lease.New {
		t.Fatal("lease/code must survive a provisiond restart")
	}
	if tok, ok := h.s.leases.TokenForPort(r1.Frpc.RemotePort); !ok || tok != r1.Frpc.LeaseToken {
		t.Fatal("plugin index must be rebuilt after restart")
	}
	st2, err := os.Stat(h.cfg.LeasesFile)
	if err != nil || st2.Mode().Perm() != 0o600 {
		t.Fatalf("leases file perm: %v", err)
	}
}

func TestSealKeyChangeKeepsPayload(t *testing.T) {
	h := newHarness(t)
	id := newInstallID(t)
	_, r1 := h.provision(req(id))
	pub, priv, _ := box.GenerateKey(rand.Reader)
	h.pub, h.priv = pub, priv
	h.cfg.ProxyCodeSealPubKey = base64.StdEncoding.EncodeToString(pub[:])
	h.start()
	st, r2 := h.provision(req(id))
	h.checkOK(st, r2) // 用新私钥能解开
	if r2.Code == r1.Code {
		t.Fatal("new seal key must re-seal the code")
	}
	if r2.Frpc.RemotePort != r1.Frpc.RemotePort || r2.Frpc.Socks5Pass != r1.Frpc.Socks5Pass {
		t.Fatal("re-seal must keep the payload")
	}
	_, r3 := h.provision(req(id))
	if r3.Code != r2.Code {
		t.Fatal("re-sealed code must then stay byte-identical")
	}
}

func TestLegacyNeverGetsLeasedReservedOrListening(t *testing.T) {
	h := newHarness(t) // 池 16000-16049, 保留 16037
	h.setBusy(16010, true)
	h.setBusy(16011, true)
	leased := map[int]bool{}
	for i := 0; i < 10; i++ {
		st, r := h.provision(req(newInstallID(t)))
		h.checkOK(st, r)
		leased[r.Frpc.RemotePort] = true
	}
	legacyBodies := []any{
		map[string]any{"license": "", "client": "425fd6813423"}, // 老客户端原样
		nil,                                 // 空 body
		map[string]any{"client": "unknown"}, // 取不到主机名
		map[string]any{"installId": "not-a-valid-id"}, // 非法 installId → 按老客户端
		map[string]any{"client": "425fd6813423", "rotate": true},
	}
	seen := map[int]bool{}
	for i := 0; i < 35; i++ { // 50 - 1 保留 - 2 监听 - 10 租约 = 37 个空闲
		st, r := h.provision(legacyBodies[i%len(legacyBodies)])
		h.checkOK(st, r)
		p := r.Frpc.RemotePort
		if leased[p] || p == 16037 || p == 16010 || p == 16011 || p < 16000 || p > 16049 {
			t.Fatalf("legacy got forbidden port %d", p)
		}
		if seen[p] {
			t.Fatalf("legacy port %d re-issued inside the hold window", p)
		}
		seen[p] = true
		if r.Lease.Sticky || !r.Lease.New || r.Frpc.LeaseToken != "" {
			t.Fatal("legacy must be non-sticky with an empty leaseToken")
		}
		if _, ok := h.s.leases.TokenForPort(p); ok {
			t.Fatal("legacy port must not be plugin-protected")
		}
	}
	// 老客户端每次都是新凭据 (跟以前一样)
	_, a := h.provision(legacyBodies[0])
	_, b := h.provision(legacyBodies[0])
	if a.Frpc.Socks5Pass == b.Frpc.Socks5Pass || a.Code == b.Code {
		t.Fatal("legacy creds must be fresh each time")
	}
	// 池耗尽(含 hold 回退后仍无空闲)时 503, 不会借用租约端口
	for p := 16000; p <= 16049; p++ {
		if !leased[p] && p != 16037 {
			h.setBusy(p, true)
		}
	}
	if st, r := h.provision(legacyBodies[0]); st != 503 || r.OK {
		t.Fatalf("exhausted pool: HTTP %d ok=%v", st, r.OK)
	}
}

func TestRotate(t *testing.T) {
	h := newHarness(t)
	id := newInstallID(t)
	_, r1 := h.provision(req(id))
	port := r1.Frpc.RemotePort

	rot := req(id)
	rot["rotate"] = true
	st, r := h.provision(rot)
	if st != 409 || r.OK || r.Error == "" || r.Frpc != nil {
		t.Fatalf("rotate on a free port must be refused: HTTP %d ok=%v", st, r.OK)
	}
	if _, again := h.provision(req(id)); again.Frpc.RemotePort != port || again.Code != r1.Code {
		t.Fatal("refused rotate must not change the lease")
	}

	h.setBusy(port, true) // 自己的端口被别人(老客户端/抢注)长期占着
	_, busyHit := h.provision(req(id))
	if !busyHit.Lease.PortBusy || busyHit.Frpc.RemotePort != port || busyHit.Lease.New {
		t.Fatal("busy own port must be a hint, not a reassignment")
	}
	st, r2 := h.provision(rot)
	h.checkOK(st, r2)
	if r2.Frpc.RemotePort == port || !r2.Lease.New || !r2.Lease.Sticky || r2.Lease.PortBusy {
		t.Fatalf("rotate must move to a new free port: lease=%+v", *r2.Lease)
	}
	// SEC-3: 换端口时凭据/令牌一并换新 —— wxbot 里的旧 code 还会拿旧口令去连旧端口 (旧端口谁都能注册)
	if r2.Frpc.Socks5User == r1.Frpc.Socks5User || r2.Frpc.Socks5Pass == r1.Frpc.Socks5Pass || r2.Frpc.LeaseToken == r1.Frpc.LeaseToken {
		t.Fatal("rotate must issue fresh user/pass/token")
	}
	if old := h.openCode(r1.Code); old.User == r2.Frpc.Socks5User || old.Pass == r2.Frpc.Socks5Pass {
		t.Fatal("the stale code must not carry credentials that work on the new port")
	}
	if r2.Code == r1.Code {
		t.Fatal("rotate must issue a new code")
	}
	_, r3 := h.provision(req(id))
	if r3.Frpc.RemotePort != r2.Frpc.RemotePort || r3.Code != r2.Code || r3.Lease.New {
		t.Fatal("rotated lease must then be stable")
	}
	// 没有租约的 installId 带 rotate: 直接发新租约
	st, r4 := h.provision(map[string]any{"installId": newInstallID(t), "rotate": true})
	h.checkOK(st, r4)
	if !r4.Lease.New || !r4.Lease.Sticky {
		t.Fatal("rotate without lease must create one")
	}
}

func TestMethodHealthAndLicense(t *testing.T) {
	h := newHarness(t)
	resp, err := http.Get(h.api.URL + "/api/provision")
	if err != nil || resp.StatusCode != 405 {
		t.Fatalf("GET provision: %v", err)
	}
	resp.Body.Close()
	resp, err = http.Get(h.api.URL + "/api/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("health: %v", err)
	}
	var hb map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&hb)
	resp.Body.Close()
	if hb["ok"] != true {
		t.Fatal("health body")
	}
	// 插件接口不挂在公网 mux 上
	resp, err = http.Post(h.api.URL+pluginPath+"?op=NewProxy", "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != 404 {
		t.Fatalf("plugin endpoint must not be on the public listener: %v", err)
	}
	resp.Body.Close()

	h.s.cfg.RequireLicense = true
	h.s.licenses = map[string]License{"WXBOT-TEST-1": {}, "WXBOT-OLD-1": {ExpiresAt: 1}}
	if st, r := h.provision(map[string]any{"license": "nope", "installId": newInstallID(t)}); st != 403 || r.OK {
		t.Fatal("bad license must be refused")
	}
	if st, _ := h.provision(map[string]any{"license": "WXBOT-OLD-1"}); st != 403 {
		t.Fatal("expired license must be refused")
	}
	st, r := h.provision(map[string]any{"license": " WXBOT-TEST-1 ", "installId": newInstallID(t)})
	h.checkOK(st, r)
}

func TestConcurrentProvision(t *testing.T) {
	h := newHarness(t)
	ids := make([]string, 12)
	for i := range ids {
		ids[i] = newInstallID(t)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	got := map[string]map[int]bool{}
	for i := 0; i < 48; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := ids[i%len(ids)]
			_, r := h.provision(req(id))
			if !r.OK {
				t.Error("provision failed")
				return
			}
			mu.Lock()
			if got[id] == nil {
				got[id] = map[int]bool{}
			}
			got[id][r.Frpc.RemotePort] = true
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	ports := map[int]bool{}
	for _, ps := range got {
		if len(ps) != 1 {
			t.Fatal("double-click race gave one installId two ports")
		}
		for p := range ps {
			if ports[p] {
				t.Fatal("two installIds share a port")
			}
			ports[p] = true
		}
	}
}

func TestNoSecretsInLogs(t *testing.T) {
	var buf bytes.Buffer
	var bufMu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		bufMu.Lock()
		defer bufMu.Unlock()
		return buf.Write(p)
	}))
	defer log.SetOutput(os.Stderr)

	h := newHarness(t)
	id := newInstallID(t)
	_, r := h.provision(req(id))
	h.setBusy(r.Frpc.RemotePort, true)
	rot := req(id)
	rot["rotate"] = true
	_, r2 := h.provision(rot)
	_, legacy := h.provision(map[string]any{"client": "425fd6813423"})
	h.plugin(t, newProxyBody("tcp", r2.Frpc.RemotePort, map[string]string{"lease": strings.Repeat("0", 32)}))

	bufMu.Lock()
	out := buf.String()
	bufMu.Unlock()
	if !strings.Contains(out, id[:8]) {
		t.Fatal("expected short installId in logs")
	}
	for name, secret := range map[string]string{
		"installId": id, "frpToken": testFrpToken, "socks5Pass": r.Frpc.Socks5Pass, "leaseToken": r.Frpc.LeaseToken,
		"legacyPass": legacy.Frpc.Socks5Pass, "code": r.Code,
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("%s leaked into logs", name)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestLoadServerConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// 旧版配置(没有任何新字段)原样能加载, 新字段取默认
	p := write("old.json", `{"listen":":8088","frpServerAddr":"203.0.113.10","frpServerPort":7000,
		"frpToken":"x","portStart":16000,"portEnd":16999,"requireLicense":false,"proxyCodeSealPubKey":""}`)
	cfg, err := loadServerConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LeasesFile != filepath.Join(dir, "leases.json") || cfg.PluginListen != "127.0.0.1:8089" ||
		cfg.LeaseSoftTTLDays != 30 || cfg.LeaseHardTTLDays != 180 || len(cfg.ReservedPorts) != 0 ||
		cfg.PluginMode != pluginModeAudit || cfg.LegacyQuarantineDays != 30 || cfg.LegacyReservePorts != -1 || cfg.RateLimit != nil {
		t.Fatalf("defaults wrong: leases=%s plugin=%s soft=%d hard=%d mode=%q quarantine=%d reserve=%d", cfg.LeasesFile, cfg.PluginListen,
			cfg.LeaseSoftTTLDays, cfg.LeaseHardTTLDays, cfg.PluginMode, cfg.LegacyQuarantineDays, cfg.LegacyReservePorts)
	}
	if r := legacyReserveFor(cfg); r != 100 { // 测试池 16000-16999
		t.Fatalf("auto legacy reserve for a 1000-port pool: %d", r)
	}
	if r := legacyReserveFor(ServerConfig{PortStart: 16000, PortEnd: 16999, ReservedPorts: []int{16327, 16327, 17000}, LegacyReservePorts: -1}); r != 99 {
		t.Fatalf("auto reserve must not count reserved ports: %d", r)
	}
	p = write("new.json", `{"frpServerAddr":"a","frpToken":"x","leasesFile":"data/l.json","reservedPorts":[16327],
		"pluginListen":"","leaseSoftTTLDays":7,"leaseHardTTLDays":7,"pluginMode":" Enforce ","legacyQuarantineDays":0,
		"legacyQuarantineSeedPorts":[16010]}`)
	cfg, err = loadServerConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LeasesFile != filepath.Join(dir, "data", "l.json") || cfg.PluginListen != "" || cfg.ReservedPorts[0] != 16327 ||
		cfg.PluginMode != pluginModeEnforce || cfg.LegacyQuarantineDays != 0 || cfg.LegacyQuarantineSeedPorts[0] != 16010 {
		t.Fatal("explicit fields not honoured")
	}
	if cfg, err = loadServerConfig(write("empty-mode.json", `{"frpServerAddr":"a","frpToken":"x","pluginMode":""}`)); err != nil ||
		cfg.PluginMode != pluginModeAudit {
		t.Fatalf("empty pluginMode must default to audit: %q %v", cfg.PluginMode, err)
	}
	for name, body := range map[string]string{
		"ttl.json":    `{"frpServerAddr":"a","frpToken":"x","leaseSoftTTLDays":30,"leaseHardTTLDays":10}`,
		"port.json":   `{"frpServerAddr":"a","frpToken":"x","portStart":17000,"portEnd":16000}`,
		"plugin.json": `{"frpServerAddr":"a","frpToken":"x","pluginListen":"8089"}`,
		"notok.json":  `{"frpServerAddr":"a"}`,
		"seal.json":   `{"frpServerAddr":"a","frpToken":"x","proxyCodeSealPubKey":"CHANGE_ME"}`,
		"mode.json":   `{"frpServerAddr":"a","frpToken":"x","pluginMode":"enforcing"}`,
		"quar.json":   `{"frpServerAddr":"a","frpToken":"x","legacyQuarantineDays":-1}`,
		"resv.json":   `{"frpServerAddr":"a","frpToken":"x","legacyReservePorts":-2}`,
		"resv2.json":  `{"frpServerAddr":"a","frpToken":"x","portStart":16000,"portEnd":16009,"legacyReservePorts":10}`,
		"listen.json": `{"frpServerAddr":"a","frpToken":"x","listen":"8088"}`,
		"typo.json":   `{"frpServerAddr":"a","frpToken":"x",}`,
	} {
		if _, err := loadServerConfig(write(name, body)); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

func TestRefuseStartWhenLeasesCorrupt(t *testing.T) {
	h := newHarness(t)
	_, _ = h.provision(req(newInstallID(t)))
	h.stop()
	if err := os.WriteFile(h.cfg.LeasesFile, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.cfg.LeasesFile+".bak", []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(h.cfg, nil, nil); err == nil {
		t.Fatal("must refuse to start with corrupt leases.json and .bak")
	}
}

// 3c 接线: provisiond 发给老客户端 / 看到在监听的端口, 隔离期内不会成为新租约端口 (跨重启)。
func TestLegacyPortNeverBecomesNewLease(t *testing.T) {
	h := newHarness(t) // 池 16000-16049, 保留 16037, 隔离 30 天
	h.cfg.LegacyReservePorts = 0
	h.start()
	_, l := h.provision(map[string]any{"license": "", "client": "425fd6813423"})
	lp := l.Frpc.RemotePort
	h.setBusy(lp, true) // 老客户端 frpc 注册上了
	if _, _, err := h.s.leases.Sweep(); err != nil {
		t.Fatal(err)
	}
	h.setBusy(lp, false)      // 然后睡着了
	h.start()                 // provisiond 重启: 痕迹从 leases.json 恢复
	for i := 0; i < 48; i++ { // 50 - 1 保留 - 1 老客户端端口
		st, r := h.provision(req(newInstallID(t)))
		h.checkOK(st, r)
		if r.Frpc.RemotePort == lp {
			t.Fatalf("legacy port %d became a new sticky lease while other ports were free", lp)
		}
	}
	// 老客户端睡醒后拿原端口重新注册: 端口不是任何人的租约 → 放行
	mustAllow(t, h.plugin(t, newProxyBody("tcp", lp, nil)), "legacy client re-registers its old port")
	// 池里只剩它了: 隔离只是偏好 —— 最后手段才给新租约 (SEC-4: 以前这里 503, 抢注几秒就能锁死新客户 7 天)
	st, r := h.provision(req(newInstallID(t)))
	h.checkOK(st, r)
	if r.Frpc.RemotePort != lp {
		t.Fatalf("last resort must be the quarantined port %d, got %d", lp, r.Frpc.RemotePort)
	}
}

// 3d / COMPAT-4: pluginListen 配了却绑不上 → provisiond【不退出】: 公网发码照常 (老客户端全靠它),
// /api/health 报 503 plugin=down, 后台重试, 端口空出来后自动绑上; SIGTERM 时把内存里的记账落盘再退出 (真跑 main)。
func TestPluginBindFailureKeepsServing(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pluginAddr := busy.Addr().String()
	pub := freeTCPAddr(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "prov.json")
	body := fmt.Sprintf(`{"listen":%q,"frpServerAddr":"127.0.0.1","frpServerPort":7000,"frpToken":"x",
		"portStart":26000,"portEnd":26009,"pluginListen":%q}`, pub, pluginAddr)
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProvisiondMain$")
	cmd.Env = append(os.Environ(), "PROVISIOND_HELPER_CFG="+cfg)
	var out syncBuffer // 子进程输出由 exec 的拷贝 goroutine 写, 测试同时在读
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	health := func() (int, map[string]any) {
		resp, err := http.Get("http://" + pub + "/api/health")
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if st, _ := health(); st != 0 {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("provisiond exited although only the plugin port was busy: %v\n%s", err, out.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("public listener never came up\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st, m := health(); st != 503 || m["plugin"] != "down" || m["ok"] != false {
		t.Fatalf("health must report the plugin down: HTTP %d %v", st, m)
	}
	resp, err := http.Post("http://"+pub+"/api/provision", "application/json", strings.NewReader(`{"license":"","client":"425fd6813423"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("old clients must still be served while the plugin port is busy: %v", err)
	}
	resp.Body.Close()
	busy.Close() // 端口空出来 → 自动绑上
	waitCond(t, 10*time.Second, "plugin listener recovers", func() bool { st, m := health(); return st == 200 && m["ok"] == true })
	if resp, err := http.Get("http://" + pub + "/api/health"); err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "{\"ok\":true}\n" { // 健康时与旧版逐字节相同
			t.Fatalf("healthy body changed: %q", b)
		}
	}
	if !strings.Contains(out.String(), "插件监听") {
		t.Fatalf("bind failure not logged:\n%s", out.String())
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("SIGTERM must exit 0: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no exit after SIGTERM")
	}
	b, err := os.ReadFile(filepath.Join(dir, "leases.json"))
	if err != nil || !strings.Contains(string(b), `"issued"`) {
		t.Fatalf("SIGTERM must flush the in-memory legacy history: %v", err)
	}
}

// syncBuffer 并发安全的输出缓冲 (子进程 stdout/stderr)。
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func waitCond(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestHelperProvisiondMain 只在被 TestPluginBindFailureExitsNonZero 当子进程拉起时才跑 main()。
func TestHelperProvisiondMain(t *testing.T) {
	cfg := os.Getenv("PROVISIOND_HELPER_CFG")
	if cfg == "" {
		t.Skip("helper process only")
	}
	listenRetry = 200 * time.Millisecond
	os.Args = []string{"provisiond", "-c", cfg}
	main()
}
