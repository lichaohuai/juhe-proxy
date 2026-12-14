//go:build ignore

// 这是给「云端 wxbot」用的参考代码：把客户端复制来的那段“代码”解码成 SOCKS5 出口，
// 并产出一个 DialContext，挂到 wxbot 的 mars/transport 拨号器上。
// 登录这次会话的所有微信流量就会从家里的宽带出去 → 微信看到住宅 IP，不算异地。
//
// 代码格式与原版 Juhebot 一致：base64(socks5://user:pass@host:port)。解码无需任何密钥。
//
// 依赖：go get golang.org/x/net/proxy
//
// 用法示意：
//
//	addr, _ := DecodeCode(codeFromClient)   // addr = "host:port"，含鉴权由下面 dialer 处理
//	dial, _ := SOCKS5DialContext(codeFromClient)
//	// 然后把 dial 用作 wxbot 建立微信长链/短链时的 DialContext
package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// DecodeSocks5 把客户端的代码解回标准 socks5 URL。
func DecodeSocks5(code string) (*url.URL, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(code))
	if err != nil {
		return nil, fmt.Errorf("base64 解码失败: %w", err)
	}
	u, err := url.Parse(string(raw))
	if err != nil || u.Scheme != "socks5" {
		return nil, fmt.Errorf("不是合法的 socks5 地址: %q", string(raw))
	}
	return u, nil
}

// SOCKS5DialContext 基于代码生成一个带超时的 DialContext，wxbot 拿去做上游拨号即可。
func SOCKS5DialContext(code string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	u, err := DecodeSocks5(code)
	if err != nil {
		return nil, err
	}
	pass, _ := u.User.Password()
	auth := &proxy.Auth{User: u.User.Username(), Password: pass}
	base := &net.Dialer{Timeout: 15 * time.Second}
	d, err := proxy.SOCKS5("tcp", u.Host, auth, base)
	if err != nil {
		return nil, err
	}
	if cd, ok := d.(proxy.ContextDialer); ok {
		return cd.DialContext, nil
	}
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		return d.Dial(network, addr)
	}, nil
}
