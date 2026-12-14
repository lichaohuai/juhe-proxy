// Package proxycode —— 「代码」(客户端复制、粘到 wxbot 的那串) 的编解码: 明文 base64(socks5://...)
// 与 WXP1: 密封盒两种格式。单独成包是为了让服务端 (cmd/provisiond) 只依赖标准库 + x/crypto,
// 不把客户端的进程内 frp (github.com/fatedier/frp) 链接进去。
package proxycode

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/crypto/nacl/box"
)

// SealedPrefix 是加密版代码的前缀。网关据此区分【加密版】与【老明文版】: 有此前缀 = 密封盒
// (只有网关私钥能解); 无前缀 = 老的 base64(socks5://...) 明文, 网关继续兼容。
const SealedPrefix = "WXP1:"

// Payload 是一条出口 SOCKS5 信息。
type Payload struct {
	Host string
	Port int
	User string
	Pass string
}

// SOCKS5URL 拼出标准代理地址。
func (p Payload) SOCKS5URL() string {
	return fmt.Sprintf("socks5://%s:%s@%s:%d", p.User, p.Pass, p.Host, p.Port)
}

// Encode：代码 = base64(socks5://user:pass@host:port)，与原版 Juhebot 完全一致。
// wxbot 端只需 base64 解码即可拿到 socks5 地址，无需共享任何密钥。
func Encode(p Payload) string {
	return base64.StdEncoding.EncodeToString([]byte(p.SOCKS5URL()))
}

// ParseSealPubKey 把 base64 的网关公钥解成 32 字节。空串 → hasKey=false (回退明文)。
func ParseSealPubKey(b64 string) (pub [32]byte, hasKey bool) {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return pub, false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return pub, false
	}
	copy(pub[:], raw)
	return pub, true
}

// EncodeSealed：用网关公钥把 socks5 地址【密封】成只有网关私钥能解的代码 (NaCl anonymous
// sealed box = Curve25519 + XSalsa20-Poly1305, 匿名: 无需发送方密钥, 客户端逆向也拿不到私钥)。
// 用户复制到的是不可读密文, 看不到明文出口地址。
// hasKey=false (未配公钥) → 回退明文 Encode, 保证老部署照常发码。
func EncodeSealed(p Payload, pub [32]byte, hasKey bool) string {
	if !hasKey {
		return Encode(p)
	}
	sealed, err := box.SealAnonymous(nil, []byte(p.SOCKS5URL()), &pub, rand.Reader)
	if err != nil {
		return Encode(p) // 极端失败也不至于发不出码
	}
	return SealedPrefix + base64.RawURLEncoding.EncodeToString(sealed)
}

// Decode：wxbot 端用。base64 解回 socks5 URL 并拆出字段。
func Decode(code string) (Payload, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(code))
	if err != nil {
		return Payload{}, fmt.Errorf("base64 解码失败: %w", err)
	}
	u, err := url.Parse(string(raw))
	if err != nil || u.Scheme != "socks5" {
		return Payload{}, fmt.Errorf("不是合法的 socks5 地址")
	}
	port, _ := strconv.Atoi(u.Port())
	pass, _ := u.User.Password()
	return Payload{
		Host: u.Hostname(),
		Port: port,
		User: u.User.Username(),
		Pass: pass,
	}, nil
}
