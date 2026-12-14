package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseAndCompareVersion(t *testing.T) {
	if _, ok := parseVersion(" 2.0.0 "); !ok {
		t.Fatal("surrounding spaces should be trimmed")
	}
	for _, bad := range []string{"", "dev", "v", "2.0.0-beta", "2..0", "2.0.0.0.1", "a.b", "2.0.x", "-1.0", "1234567.0", "+1.0"} {
		if _, ok := parseVersion(bad); ok {
			t.Fatalf("%q should be invalid", bad)
		}
	}
	cases := []struct {
		a, b string
		want int
	}{
		{"2.0.0", "2.0.0", 0}, {"2.0", "2.0.0", 0}, {"v2.0.1", "2.0.0", 1}, {"2.0.0", "2.0.1", -1},
		{"2.10.0", "2.9.9", 1}, {"3", "2.99.99", 1}, {"2.0.0.1", "2.0.0", 1},
	}
	for _, c := range cases {
		a, _ := parseVersion(c.a)
		b, _ := parseVersion(c.b)
		if got := compareVersion(a, b); got != c.want {
			t.Fatalf("compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

// manifestServer 起一个本机清单服务 (回环 http 被 CheckAPIURL 允许, 只给测试用)。
func manifestServer(t *testing.T, status int, body func(base string) string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body(srv.URL)))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func manifestJSON(m ReleaseManifest) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func TestCheckUpdate(t *testing.T) {
	ctx := context.Background()
	full := func(base string) string {
		return manifestJSON(ReleaseManifest{Version: "2.0.1", Notes: "修复若干问题", Page: base + "/",
			Downloads: map[string]string{
				"windows-amd64": base + "/client/2.0.1/wxbot-proxy-2.0.1-windows-amd64.exe",
				"darwin-arm64":  "2.0.1/wxbot-proxy-2.0.1-macos-applesilicon.zip", // 相对地址按清单所在目录 (/client/) 解析
			}})
	}
	srv, _ := manifestServer(t, 200, full)
	url := srv.URL + "/client/latest.json"

	info, ok, err := CheckUpdate(ctx, nil, url, "2.0.0", "windows", "amd64")
	if err != nil || !ok || info.Latest != "2.0.1" || info.Required || info.Notes != "修复若干问题" || info.Site != "127.0.0.1" ||
		info.URL != srv.URL+"/client/2.0.1/wxbot-proxy-2.0.1-windows-amd64.exe" {
		t.Fatalf("newer: ok=%v err=%v info=%+v", ok, err, info)
	}
	if info, ok, _ = CheckUpdate(ctx, nil, url, "2.0.0", "darwin", "arm64"); !ok ||
		info.URL != srv.URL+"/client/2.0.1/wxbot-proxy-2.0.1-macos-applesilicon.zip" {
		t.Fatalf("relative download: %+v", info)
	}
	if info, ok, _ = CheckUpdate(ctx, nil, url, "2.0.0", "linux", "amd64"); !ok || info.URL != srv.URL+"/" {
		t.Fatalf("no platform build → fall back to page: %+v", info)
	}
	for _, cur := range []string{"2.0.1", "2.0.2", "v2.0.1", "3"} {
		if _, ok, err := CheckUpdate(ctx, nil, url, cur, "windows", "amd64"); ok || err != nil {
			t.Fatalf("current %s: should be up to date (ok=%v err=%v)", cur, ok, err)
		}
	}
	if _, ok, err := CheckUpdate(ctx, nil, url, "dev", "windows", "amd64"); ok || err != nil {
		t.Fatal("dev build must never be prompted")
	}
}

// 发布写错: 最低版本高于最新版本 → 当清单错误, 谁都不提示 (否则连最新版也挂一个关不掉的「必须更新」)。
// 清单回退到更老的版本 → 不提示降级。
func TestCheckUpdateInconsistentManifest(t *testing.T) {
	srv, _ := manifestServer(t, 200, func(base string) string {
		return manifestJSON(ReleaseManifest{Version: "2.0.1", MinVersion: "2.1.0", Page: base + "/"})
	})
	for _, cur := range []string{"2.0.0", "2.0.1", "2.0.9"} {
		if _, ok, err := CheckUpdate(context.Background(), nil, srv.URL+"/latest.json", cur, "windows", "amd64"); ok || err == nil {
			t.Fatalf("cur %s: minVersion > version must be a manifest error, got ok=%v err=%v", cur, ok, err)
		}
	}
	old, _ := manifestServer(t, 200, func(base string) string {
		return manifestJSON(ReleaseManifest{Version: "2.0.0", MinVersion: "2.0.0", Page: base + "/"})
	})
	if _, ok, err := CheckUpdate(context.Background(), nil, old.URL+"/latest.json", "2.0.3", "windows", "amd64"); ok || err != nil {
		t.Fatalf("rolled-back manifest must not prompt a downgrade: ok=%v err=%v", ok, err)
	}
}

func TestCheckUpdateRequired(t *testing.T) {
	srv, _ := manifestServer(t, 200, func(base string) string {
		return manifestJSON(ReleaseManifest{Version: "2.1.0", MinVersion: "2.0.5", Page: base + "/"})
	})
	info, ok, err := CheckUpdate(context.Background(), nil, srv.URL+"/latest.json", "2.0.0", "windows", "amd64")
	if err != nil || !ok || !info.Required || info.Latest != "2.1.0" {
		t.Fatalf("below minVersion must be required: ok=%v err=%v %+v", ok, err, info)
	}
	info, ok, _ = CheckUpdate(context.Background(), nil, srv.URL+"/latest.json", "2.0.5", "windows", "amd64")
	if !ok || info.Required {
		t.Fatalf("at minVersion: newer but not required: %+v", info)
	}
}

func TestCheckUpdateRejectsForeignOrUnsafeLinks(t *testing.T) {
	ctx := context.Background()
	for name, dl := range map[string]string{
		"other host":                   "https://evil.example.com/wxbot.exe",
		"plain http other host":        "http://203.0.113.9/wxbot.exe",
		"query string":                 "/x.exe?a b\"c --x",
		"javascript":                   "javascript:alert(1)",
		"file":                         "file:///C:/Windows/System32/calc.exe",
		"protocol-relative other host": "//evil.example.com/x.exe",
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := manifestServer(t, 200, func(string) string {
				return manifestJSON(ReleaseManifest{Version: "9.0.0", Downloads: map[string]string{"windows-amd64": dl}})
			})
			if _, ok, err := CheckUpdate(ctx, nil, srv.URL+"/latest.json", "2.0.0", "windows", "amd64"); ok || err == nil {
				t.Fatalf("link %q must be rejected (ok=%v err=%v)", dl, ok, err)
			}
		})
	}
}

func TestCheckUpdateBadResponses(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"http 404":       {404, `{"version":"9.0.0"}`},
		"not json":       {200, `<html>恭喜，站点创建成功</html>`},
		"bad version":    {200, `{"version":"9.0.0-rc1"}`},
		"bad minVersion": {200, `{"version":"9.0.0","minVersion":"x"}`},
		"oversized body": {200, `{"version":"9.0.0","notes":"` + strings.Repeat("a", updateBodyMax) + `"}`},
		"no link at all": {200, `{"version":"9.0.0"}`},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := manifestServer(t, c.status, func(string) string { return c.body })
			if _, ok, err := CheckUpdate(ctx, nil, srv.URL+"/latest.json", "2.0.0", "windows", "amd64"); ok || err == nil {
				t.Fatalf("want error, got ok=%v err=%v", ok, err)
			}
		})
	}
	// 明文 http 的非本机地址: 不发请求直接拒
	if _, _, err := CheckUpdate(ctx, nil, "http://203.0.113.9/latest.json", "2.0.0", "windows", "amd64"); err == nil {
		t.Fatal("plain http manifest URL must be rejected")
	}
}

// 清单地址被跳转到别的域名: 与发码请求同一套跳转约束, 当错误处理 (不提示)。
func TestCheckUpdateRejectsCrossHostRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:1/latest.json", http.StatusFound)
	}))
	defer srv.Close()
	if _, ok, err := CheckUpdate(context.Background(), nil, srv.URL+"/latest.json", "2.0.0", "windows", "amd64"); ok || err == nil {
		t.Fatalf("cross-host redirect must fail: ok=%v err=%v", ok, err)
	}
}

func TestCleanNotes(t *testing.T) {
	got := cleanNotes("第一行\r\n第二行\x1b[31m红\x00\t")
	if got != "第一行\n第二行[31m红" {
		t.Fatalf("control chars: %q", got)
	}
	long := cleanNotes(strings.Repeat("字", updateNotesMax+50))
	if n := len([]rune(long)); n != updateNotesMax+1 || !strings.HasSuffix(long, "…") {
		t.Fatalf("truncate: %d runes", n)
	}
}

func TestValidateUpdateURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://wxproxy.example.com/client/2.0.1/x.exe": true,
		"http://127.0.0.1:8080/x.exe":                    true,
		"http://wxproxy.example.com/x.exe":               false,
		"https://user:pw@wxproxy.example.com/x.exe":      false,
		"https://wxproxy.example.com/x.exe?a=1":          false,
		"https://wxproxy.example.com/#darwin-arm64":      true,
		"javascript:alert(1)":                            false,
		"":                                               false,
	} {
		if (ValidateUpdateURL(u) == nil) != ok {
			t.Fatalf("%q: want ok=%v", u, ok)
		}
	}
}

// 链接规则直接对 https 清单地址测 (上面的端到端用例只能用回环 http, 有些情况会因为别的原因被拒)。
func TestSameSiteURL(t *testing.T) {
	base, _ := url.Parse("https://wxproxy.example.com/client/latest.json")
	for raw, want := range map[string]string{
		"2.0.1/wxbot-proxy-2.0.1-windows-amd64.exe": "https://wxproxy.example.com/client/2.0.1/wxbot-proxy-2.0.1-windows-amd64.exe",
		"https://WXPROXY.example.com/client/x.exe":  "https://wxproxy.example.com/client/x.exe",
		"/#darwin-arm64": "https://wxproxy.example.com/#darwin-arm64",
		"https://wxproxy.example.com/客户端/x.exe":           "https://wxproxy.example.com/%E5%AE%A2%E6%88%B7%E7%AB%AF/x.exe",
		"http://wxproxy.example.com/x.exe":                "", // 明文
		"https://u:p@wxproxy.example.com/x.exe":           "", // 账号密码
		"https://wxproxy.example.com:8443/x.exe":          "", // 换端口
		"https://wxproxy.example.com/x.exe?a=1":           "", // 查询串
		"https://wxproxy.example.com/x.exe?":              "", // 空查询串
		"https://wxproxy.example.com/x.exe#a b":           "", // 锚点带空格
		"https://wxproxy.example.com/x.exe#\" --arg":      "",
		"https://wxproxy.example.com.evil.com/x.exe":      "",
		"https://evil.com/?https://wxproxy.example.com/x": "",
	} {
		got, ok := sameSiteURL(base, raw)
		if (want == "") == ok || got != want {
			t.Fatalf("%q: got %q ok=%v, want %q", raw, got, ok, want)
		}
		if ok && ValidateUpdateURL(got) != nil {
			t.Fatalf("%q: accepted URL must also pass ValidateUpdateURL", got)
		}
	}
}

// updateURL 只来自编译期默认 / JUHE_UPDATE_URL: 「下载」目录里被塞的 config.json 改不了它 (apiURL 照旧可以)。
func TestUpdateURLNotFromConfigJSON(t *testing.T) {
	old := defaultUpdateURL
	defaultUpdateURL = "https://wxproxy.example.com/client/latest.json"
	t.Cleanup(func() { defaultUpdateURL = old })
	p := t.TempDir() + "/config.json"
	if err := os.WriteFile(p, []byte(`{"apiURL":"https://api.example.com/api/provision","updateURL":"https://evil.example.com/latest.json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JUHE_CONFIG", p)
	t.Setenv("JUHE_UPDATE_URL", "")
	cfg := LoadConfig()
	if cfg.APIURL != "https://api.example.com/api/provision" || cfg.UpdateURL != defaultUpdateURL {
		t.Fatalf("config.json must not override updateURL: %+v", cfg)
	}
	t.Setenv("JUHE_UPDATE_URL", "https://staging.example.com/latest.json")
	if got := LoadConfig().UpdateURL; got != "https://staging.example.com/latest.json" {
		t.Fatalf("env override: %q", got)
	}
}
