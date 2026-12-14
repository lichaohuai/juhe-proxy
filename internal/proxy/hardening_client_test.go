package proxy

// 审查发现的回归锁 (客户端): SEC-2 / W4 / W5 / W6 / F2(failure, 提示文案)。

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// SEC-2: 新客户端只走 https (本机回环 http 仅供测试); 明文地址根本不发请求。
func TestCheckAPIURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://bot.example.com/api/provision":       true,
		"HTTPS://bot.example.com/api/provision":       true,
		"http://127.0.0.1:8088/api/provision":         true,
		"http://127.9.9.9/api/provision":              true,
		"http://[::1]:8088/api/provision":             true,
		"http://localhost:8088/api/provision":         true,
		"http://192.0.2.10:8088/api/provision":        false,
		"http://bot.example.com/api/provision":        false,
		"http://127.0.0.1.evil.example/api/provision": false,
		"ftp://bot.example.com/x":                     false,
		"bot.example.com/api/provision":               false,
		"":                                            false,
	} {
		if got := CheckAPIURL(u) == nil; got != ok {
			t.Errorf("CheckAPIURL(%q) ok=%v want %v", u, got, ok)
		}
	}
	if ok, why := (Config{APIURL: "http://192.0.2.10:8088/api/provision"}).Valid(); ok || !strings.Contains(why, "https") {
		t.Fatalf("plain-http config must be invalid with a clear reason: %v %q", ok, why)
	}
}

type countingRT struct{ n atomic.Int32 }

func (c *countingRT) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("must not be called")
}

func TestProvisionLeaseRefusesPlainHTTP(t *testing.T) {
	rt := &countingRT{}
	_, err := ProvisionLease(context.Background(), &http.Client{Transport: rt}, "http://203.0.113.10:8088/api/provision",
		ProvisionRequest{InstallID: "0123456789abcdef0123456789abcdef"})
	var pe *ProvisionError
	if !errors.As(err, &pe) || pe.Kind != ErrKindConfig || pe.Retryable() {
		t.Fatalf("plain-http apiURL must be a (non-retryable) config error, got %v", err)
	}
	if rt.n.Load() != 0 {
		t.Fatal("no request (with the installId) may be sent over plain http")
	}
}

// SEC-2: 跟着旧版本拷过来的 config.json 里的明文地址, 换成编译期注入的 https 地址; 别的地址原样保留。
func TestLoadConfigRewritesLegacyPlainURL(t *testing.T) {
	old := defaultAPIURL
	defer func() { defaultAPIURL = old }()
	defaultAPIURL = "https://bot.example.com/api/provision"
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	t.Setenv("JUHE_CONFIG", p)
	t.Setenv("JUHE_API_URL", "")
	os.WriteFile(p, []byte(`{"apiURL":"http://192.0.2.10:8088/api/provision","frpcPath":"x"}`), 0o600)
	if got := LoadConfig().APIURL; got != defaultAPIURL {
		t.Fatalf("legacy plain URL must be upgraded to the built-in https URL, got %s", got)
	}
	os.WriteFile(p, []byte(`{"apiURL":"http://10.0.0.5:8088/api/provision"}`), 0o600)
	if cfg := LoadConfig(); cfg.APIURL != "http://10.0.0.5:8088/api/provision" {
		t.Fatalf("other URLs are kept verbatim (and then refused by Valid): %s", cfg.APIURL)
	} else if ok, _ := cfg.Valid(); ok {
		t.Fatal("custom plain-http URL must be invalid")
	}
}

// W5: 「.app 旁边的 config.json」只在 macOS 的 X.app/Contents/MacOS/ 下才找; Windows 上那会是盘符根目录。
func TestCandidatePathsAppSiblingOnlyForMacApp(t *testing.T) {
	has := func(paths []string, want string) bool {
		for _, p := range paths {
			if filepath.Clean(p) == filepath.Clean(want) {
				return true
			}
		}
		return false
	}
	win := candidatePaths("windows", filepath.Join("D:", "soft", "wxbot", "wxbot.exe"), "")
	for _, p := range win {
		if strings.Contains(p, "..") {
			t.Fatalf("windows must not look above the exe dir: %v", win)
		}
	}
	if !has(win, filepath.Join("D:", "soft", "wxbot", "config.json")) {
		t.Fatalf("exe-dir config.json missing: %v", win)
	}
	mac := candidatePaths("darwin", "/Applications/wxbot.app/Contents/MacOS/wxbot", "")
	if !has(mac, "/Applications/config.json") {
		t.Fatalf(".app sibling missing on macOS: %v", mac)
	}
	if bare := candidatePaths("darwin", "/usr/local/bin/wxbot", ""); len(bare) != 2 {
		t.Fatalf("non-.app macOS binary must not look three levels up: %v", bare)
	}
	if env := candidatePaths("linux", "/opt/x/wxbot", "/etc/juhe.json"); env[0] != "/etc/juhe.json" {
		t.Fatalf("JUHE_CONFIG first: %v", env)
	}
}

// W4: client.json 被杀软短暂占用 (读 / rename 失败几次) 时要重试, 不能整次运行都用临时 ID。
func TestInstallIDRetriesTransientFSErrors(t *testing.T) {
	oldRead, oldRename, oldDelay := readFileFn, renameFn, fsRetryDelay
	defer func() { readFileFn, renameFn, fsRetryDelay = oldRead, oldRename, oldDelay }()
	fsRetryDelay = time.Millisecond
	sharing := &fs.PathError{Op: "open", Path: "client.json", Err: errors.New("The process cannot access the file because it is being used by another process.")}

	dir := t.TempDir()
	var renames int
	renameFn = func(a, b string) error {
		if renames++; renames <= 2 {
			return &os.LinkError{Op: "rename", Old: a, New: b, Err: sharing.Err}
		}
		return os.Rename(a, b)
	}
	created := loadOrCreateInstallID(dir)
	if !created.Persisted || created.Warning != "" || renames != 3 {
		t.Fatalf("create must retry a transient rename failure: %+v renames=%d", created, renames)
	}

	var reads int
	readFileFn = func(p string) ([]byte, error) {
		if reads++; reads <= 3 {
			return nil, sharing
		}
		return os.ReadFile(p)
	}
	again := loadOrCreateInstallID(dir)
	if !again.Persisted || again.ID != created.ID || again.Warning != "" {
		t.Fatalf("read must retry a transient failure and keep the saved ID: %+v", again)
	}
	// 一直读不了: 仍然不覆盖文件, 用临时 ID, 提示里不带完整路径 (W6)
	readFileFn = func(string) ([]byte, error) {
		return nil, &fs.PathError{Op: "open", Path: filepath.Join(dir, "client.json"), Err: fs.ErrPermission}
	}
	tmp := loadOrCreateInstallID(dir)
	if tmp.Persisted || tmp.ID == created.ID || strings.Contains(tmp.Warning, dir) || !strings.Contains(tmp.Warning, "client.json") {
		t.Fatalf("persistent read failure: %+v", tmp)
	}
}

// W6: 文件错误只带「操作 + 文件名」, 不带目录 (目录里有用户名)。
func TestDescribeFSErrorHidesDirectories(t *testing.T) {
	_, err := os.Open(filepath.Join(t.TempDir(), "secret-user-dir", "instance.lock"))
	got := DescribeFSError(err)
	if strings.Contains(got, "secret-user-dir") || !strings.HasPrefix(got, "open instance.lock: ") {
		t.Fatalf("DescribeFSError = %q", got)
	}
	if DescribeFSError(errors.New("plain")) != "plain" {
		t.Fatal("non-path errors unchanged")
	}
}

// F2 (failure): 服务器说明了自己暂时分配不了 (端口池满 503 / 限流 429 带 JSON error) → 仍自动重试,
// 但标题/提示不能再叫用户「检查本机网络」。
func TestProvisionServerBusyIsNotANetworkHint(t *testing.T) {
	status := http.StatusServiceUnavailable
	body := `{"ok":false,"error":"端口池已满, 请联系管理员"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	defer srv.Close()
	_, err := ProvisionLease(context.Background(), nil, srv.URL, ProvisionRequest{})
	var pe *ProvisionError
	if !errors.As(err, &pe) || !pe.Retryable() || !pe.ServerBusy || pe.Msg != "端口池已满, 请联系管理员" {
		t.Fatalf("503 with an explanation: %+v", pe)
	}
	status, body = http.StatusBadGateway, "<html>bad gateway</html>"
	_, err = ProvisionLease(context.Background(), nil, srv.URL, ProvisionRequest{})
	if !errors.As(err, &pe) || !pe.Retryable() || pe.ServerBusy {
		t.Fatalf("502 HTML is not a server explanation: %+v", pe)
	}

	ff := &fakeFactory{}
	prov := ProvisionerFunc(func(context.Context, bool) (Lease, error) {
		return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Status: 503, Msg: "端口池已满, 请联系管理员", ServerBusy: true}
	})
	s, _ := newTestSession(t, prov, ff)
	s.Start()
	st := waitSnap(t, s, "busy hint", func(st Status) bool { return st.State == StateReconnecting && st.NextRetryAt.After(time.Time{}) })
	if strings.Contains(st.Hint, "网络") || !strings.Contains(st.Title, "繁忙") || !strings.Contains(st.Hint, "端口池已满") {
		t.Fatalf("server-busy must not blame the local network: title=%q hint=%q", st.Title, st.Hint)
	}
}
