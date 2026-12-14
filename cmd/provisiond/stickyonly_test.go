package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stickyOnly: 与老客户端分开部署的新 frps 配套的 provisiond, 只服务带 installId 的新客户端。

func newStickyOnlyHarness(t *testing.T, mode string) *harness {
	t.Helper()
	h := newHarness(t)
	h.cfg.StickyOnly = true
	h.cfg.LegacyQuarantineDays, h.cfg.LegacyReservePorts = 0, 0 // loadServerConfig 会强制成 0; harness 直接喂 newServer, 手工对齐
	h.cfg.PluginMode = mode
	h.start()
	return h
}

// 客户端 (internal/proxy/session.go) 按拒绝原因里的这些子串分流: 冲突 → 等端口释放 / 不可用 → 换端口。
// 「没有租约」必须走第三条路 (重连超时后重新发码拿回自己的租约), 所以一个都不能带。
var clientRoutedReasons = []string{"port already used", "already exists", "port unavailable", "port not allowed"}

func TestStickyOnlyRejectsLegacyProvision(t *testing.T) {
	h := newStickyOnlyHarness(t, pluginModeEnforce)
	for name, body := range map[string]any{
		"empty body":              nil,
		"old client (no install)": map[string]any{"license": "", "client": "425fd6813423"},
		"malformed installId":     map[string]any{"client": "425fd6813423", "installId": "abc123"},
	} {
		code, r := h.provision(body)
		if code != 400 || r.OK || r.Frpc != nil || r.Code != "" || !strings.Contains(r.Error, "新版客户端") {
			t.Fatalf("%s: want 400 without any line params, got HTTP %d ok=%v err=%q", name, code, r.OK, r.Error)
		}
	}
	code, r := h.provision(req(newInstallID(t)))
	h.checkOK(code, r)
	if !r.Lease.Sticky {
		t.Fatal("new client must still get a sticky lease")
	}
}

func TestStickyOnlyPluginRejectsUnleasedPort(t *testing.T) {
	h := newStickyOnlyHarness(t, pluginModeEnforce)
	_, r := h.provision(req(newInstallID(t)))
	port, tok := r.Frpc.RemotePort, r.Frpc.LeaseToken

	mustAllow(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": tok})), "own lease")
	mustReject(t, h.plugin(t, newProxyBody("tcp", port, nil)), "leased port without token", "missing lease token")
	mustReject(t, h.plugin(t, newProxyBody("tcp", port, map[string]string{"lease": strings.Repeat("0", 32)})), "leased port, wrong token", "mismatch")

	other := h.cfg.PortStart
	if other == port {
		other++
	}
	for name, metas := range map[string]map[string]string{"no metas": nil, "junk token": {"lease": strings.Repeat("a", 32)}} {
		for _, p := range []int{other, h.cfg.PortEnd + 500} { // 池内无租约 / 池外
			res := h.plugin(t, newProxyBody("tcp", p, metas))
			if res.status != 200 || !res.resp.Reject || !res.resp.Unchange ||
				!strings.Contains(res.resp.RejectReason, "has no wxbot-proxy lease") {
				t.Fatalf("unleased port %d (%s): want reject, got reject=%v reason=%q", p, name, res.resp.Reject, res.resp.RejectReason)
			}
			for _, bad := range clientRoutedReasons {
				if strings.Contains(res.resp.RejectReason, bad) {
					t.Fatalf("reason %q contains %q: client would misroute it", res.resp.RejectReason, bad)
				}
			}
		}
	}
}

func TestStickyOnlyPluginAuditOnlyLogs(t *testing.T) {
	h := newStickyOnlyHarness(t, pluginModeAudit)
	mustAllow(t, h.plugin(t, newProxyBody("tcp", h.cfg.PortStart, nil)), "unleased port in audit mode")
}

// 租约库打不开 (降级) 时没有租约信息: 与没有插件时一样放行, 免得已在线的新客户端断线后全部连不回来。
// 形态检查照常。
func TestStickyOnlyDegradedAllowsUnleased(t *testing.T) {
	h := newHarness(t)
	cfg := h.cfg
	cfg.StickyOnly, cfg.PluginMode = true, pluginModeEnforce
	s := newDegradedServer(cfg, errors.New("leases.json 与 .bak 都损坏"))
	plug := httptest.NewServer(s.pluginMux())
	defer plug.Close()
	mustAllow(t, h.pluginAt(t, plug.URL, newProxyBody("tcp", cfg.PortStart+3, nil)), "re-registration while the lease store is broken")
	if res := h.pluginAt(t, plug.URL, newProxyBody("tcp", 0, nil)); !res.resp.Reject {
		t.Fatal("shape checks still apply in degraded mode")
	}
}

func TestLoadServerConfigStickyOnlyDisablesLegacyKnobs(t *testing.T) {
	p := writeTempConfig(t, `{"listen":"127.0.0.1:8098","frpServerAddr":"203.0.113.20","frpServerPort":7001,"frpToken":"x",
		"portStart":22000,"portEnd":22999,"stickyOnly":true,"legacyQuarantineDays":30,"legacyReservePorts":5,
		"legacyQuarantineSeedPorts":[22001,22002],"pluginListen":"127.0.0.1:8099","pluginMode":"enforce"}`)
	cfg, err := loadServerConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.StickyOnly || cfg.LegacyQuarantineDays != 0 || cfg.LegacyReservePorts != 0 || cfg.LegacyQuarantineSeedPorts != nil ||
		legacyReserveFor(cfg) != 0 || cfg.PluginMode != pluginModeEnforce {
		t.Fatalf("stickyOnly must force legacy knobs off: quarantine=%d reserve=%d seeds=%v", cfg.LegacyQuarantineDays,
			cfg.LegacyReservePorts, cfg.LegacyQuarantineSeedPorts)
	}
	// 没写 stickyOnly 的老配置不受影响
	cfg, err = loadServerConfig(writeTempConfig(t, `{"frpServerAddr":"203.0.113.10","frpToken":"x"}`))
	if err != nil || cfg.StickyOnly || cfg.LegacyQuarantineDays != 30 || cfg.LegacyReservePorts != -1 {
		t.Fatalf("default config changed: err=%v stickyOnly=%v", err, cfg.StickyOnly)
	}
}

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "provisiond-config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
