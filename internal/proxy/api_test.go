package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"
)

func TestProvisionLeaseRequestAndResponse(t *testing.T) {
	var got map[string]any
	var ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		ua = r.Header.Get("User-Agent")
		io.WriteString(w, `{"ok":true,"code":"WXP1:abc","frpc":{"serverAddr":"1.2.3.4","serverPort":7000,"token":"tk",
			"remotePort":16001,"socks5User":"u_x","socks5Pass":"pw","leaseToken":"0123456789abcdef0123456789abcdef"},
			"lease":{"sticky":true,"new":false,"portBusy":true}}`)
	}))
	defer srv.Close()

	l, err := ProvisionLease(context.Background(), nil, srv.URL, ProvisionRequest{
		License: "L", Client: "abcdefabcdef", InstallID: "0123456789abcdef0123456789abcdef",
		Rotate: true, ClientVersion: "1.2.3",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 请求体字段严格按约定：license/client/installId/rotate/clientVersion/os/arch。
	want := map[string]any{
		"license": "L", "client": "abcdefabcdef", "installId": "0123456789abcdef0123456789abcdef",
		"rotate": true, "clientVersion": "1.2.3", "os": runtime.GOOS, "arch": runtime.GOARCH,
	}
	if len(got) != len(want) {
		t.Errorf("请求字段数不对: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("请求字段 %s = %v, want %v", k, got[k], v)
		}
	}
	if ua == "" {
		t.Error("应带 User-Agent")
	}
	if l.Code != "WXP1:abc" || l.Params.RemotePort != 16001 || l.Params.LeaseToken != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("响应解析不对: %+v", l)
	}
	if !l.Info.Sticky || l.Info.New || !l.Info.PortBusy {
		t.Fatalf("lease 信息解析不对: %+v", l.Info)
	}
}

// 老后端(没有 leaseToken / lease 字段)也要能用。
func TestProvisionLeaseOldBackend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ok":true,"code":"c29ja3M1Oi8v","frpc":{"serverAddr":"1.2.3.4","serverPort":7000,"token":"tk","remotePort":16002,"socks5User":"u","socks5Pass":"p"}}`)
	}))
	defer srv.Close()
	l, err := ProvisionLease(context.Background(), nil, srv.URL, ProvisionRequest{})
	if err != nil || l.Params.LeaseToken != "" || l.Info.Sticky {
		t.Fatalf("老后端响应: %+v err=%v", l, err)
	}
	// 旧签名仍可用
	p, code, err := Provision(srv.URL, "", "abc")
	if err != nil || p.RemotePort != 16002 || code == "" {
		t.Fatalf("Provision 旧签名: %+v %q %v", p, code, err)
	}
}

func TestProvisionLeaseErrorClassification(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		kind   ErrKind
		retry  bool
	}{
		{"403 license", 403, `{"ok":false,"error":"授权码无效"}`, ErrKindLicense, false},
		{"401 no body (gateway)", 401, ``, ErrKindNetwork, true},
		{"403 nginx html (gateway/WAF)", 403, `<html><center>403 Forbidden</center></html>`, ErrKindNetwork, true},
		{"403 json without error", 403, `{"ok":false}`, ErrKindNetwork, true},
		{"500", 500, `{"ok":false,"error":"boom"}`, ErrKindNetwork, true},
		{"502 html", 502, `<html>bad gateway</html>`, ErrKindNetwork, true},
		{"503 pool full", 503, `{"ok":false,"error":"端口池已满"}`, ErrKindNetwork, true},
		{"429", 429, ``, ErrKindNetwork, true},
		{"200 captive portal html", 200, `<html>login</html>`, ErrKindNetwork, true},
		{"409 rotate refused", 409, `{"ok":false,"error":"端口未被占用，不需要换"}`, ErrKindRejected, false},
		{"200 ok:false", 200, `{"ok":false,"error":"refused"}`, ErrKindRejected, false},
		{"200 ok but no frpc", 200, `{"ok":true}`, ErrKindNetwork, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				io.WriteString(w, c.body)
			}))
			defer srv.Close()
			_, err := ProvisionLease(context.Background(), nil, srv.URL, ProvisionRequest{})
			var pe *ProvisionError
			if !errors.As(err, &pe) {
				t.Fatalf("应返回 *ProvisionError: %v", err)
			}
			if pe.Kind != c.kind || pe.Retryable() != c.retry || pe.Msg == "" {
				t.Fatalf("got kind=%s retry=%v msg=%q", pe.Kind, pe.Retryable(), pe.Msg)
			}
		})
	}

	// 连接被拒 = 网络错误，可重试
	_, err := ProvisionLease(context.Background(), nil, "http://127.0.0.1:1/api/provision", ProvisionRequest{})
	var pe *ProvisionError
	if !errors.As(err, &pe) || pe.Kind != ErrKindNetwork {
		t.Fatalf("连接失败应为 network: %v", err)
	}
	// 空地址 = 配置错误
	if _, err := ProvisionLease(context.Background(), nil, "", ProvisionRequest{}); !errors.As(err, &pe) || pe.Kind != ErrKindConfig {
		t.Fatalf("空地址应为 config: %v", err)
	}
	// ctx 取消原样返回，不当成网络错误
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer hang.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := ProvisionLease(ctx, nil, hang.URL, ProvisionRequest{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx 结束应返回 ctx.Err(): %v", err)
	}
}

// 跳转也必须守住 https / 原域名 (CheckAPIURL 只校验第一跳): 被拒的跳转当网络错误后台重试, 且不会真的发出去。
func TestProvisionLeaseRejectsUnsafeRedirect(t *testing.T) {
	cases := []struct{ name, location string }{
		{"to plain http", "http://203.0.113.10/api/provision"},
		{"to other host", "http://localhost:1/api/provision"}, // 回环 http 本身合法, 但换了域名
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, c.location, http.StatusTemporaryRedirect)
			}))
			defer srv.Close()
			_, err := ProvisionLease(context.Background(), nil, srv.URL, ProvisionRequest{})
			var pe *ProvisionError
			if !errors.As(err, &pe) || pe.Kind != ErrKindNetwork || !pe.Retryable() {
				t.Fatalf("应返回可重试的网络错误, got %v", err)
			}
		})
	}
}

func TestProvisionLeaseFollowsSameHostRedirect(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, srv.URL+"/api/provision", http.StatusPermanentRedirect)
			return
		}
		io.WriteString(w, `{"ok":true,"frpc":{"serverAddr":"198.51.100.1","serverPort":7000,"token":"t","remotePort":16001,"socks5User":"u","socks5Pass":"p"}}`)
	}))
	defer srv.Close()
	l, err := ProvisionLease(context.Background(), nil, srv.URL+"/old", ProvisionRequest{})
	if err != nil || l.Params.RemotePort != 16001 {
		t.Fatalf("同域名跳转(308, 保留 POST)应放行: port=%d err=%v", l.Params.RemotePort, err)
	}
}

// 调用方传进来的 client 不能被改 (withSafeRedirect 复制一份)。
func TestProvisionLeaseDoesNotMutateCallerClient(t *testing.T) {
	hc := &http.Client{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	_, _ = ProvisionLease(context.Background(), hc, srv.URL, ProvisionRequest{})
	if hc.CheckRedirect != nil {
		t.Fatal("调用方的 http.Client 被改了")
	}
}
