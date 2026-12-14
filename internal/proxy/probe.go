package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// 端到端探测：从本机连公网端口 serverAddr:remotePort，走一遍 SOCKS5 握手 + 账号密码认证，
// 认证通过就断开，不发 CONNECT、不产生任何出网流量。能通过说明 frps 监听、控制连接、
// 工作连接、socks5 插件整条链路都是好的——这比 frp 自己报的 "running" 更可信。

// probeStage 标记探测失败发生在哪一步。
type probeStage string

const (
	probeStageDial     probeStage = "dial"     // 连不上公网端口(可能是本机防火墙不让连这个端口，也可能端口已不在)
	probeStageGreeting probeStage = "greeting" // 连上了但 SOCKS5 协商失败 / 超时 → 隧道后半段断了
	probeStageAuth     probeStage = "auth"     // 认证被拒 → 端口上跑的不是我们的隧道
)

type probeError struct {
	stage probeStage
	err   error
}

func (e *probeError) Error() string {
	return fmt.Sprintf("socks5 探测失败(%s): %v", e.stage, e.err)
}
func (e *probeError) Unwrap() error { return e.err }

// probeStageOf 返回探测错误所在阶段，非探测错误返回空串。
func probeStageOf(err error) probeStage {
	var pe *probeError
	if errors.As(err, &pe) {
		return pe.stage
	}
	return ""
}

// probeSocks5 对 host:port 做一次 SOCKS5 用户名密码认证探测。整个过程受 timeout 限制。
func probeSocks5(ctx context.Context, host string, port int, user, pass string, timeout time.Duration) error {
	if len(user) == 0 || len(user) > 255 || len(pass) > 255 {
		return &probeError{probeStageAuth, errors.New("socks5 账号或密码长度不合法")}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return &probeError{probeStageDial, err}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// ctx 被取消(比如 Stop)时立刻打断读写。
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	// 协商：版本 5，1 种方法，0x02 = 用户名密码。
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return &probeError{probeStageGreeting, err}
	}
	var rep [2]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return &probeError{probeStageGreeting, err}
	}
	if rep[0] != 0x05 {
		return &probeError{probeStageGreeting, fmt.Errorf("不是 SOCKS5 服务(ver=%#x)", rep[0])}
	}
	if rep[1] != 0x02 {
		// 0x00 = 不要认证：端口上跑的不是我们带口令的隧道；0xFF = 不接受用户名密码。
		return &probeError{probeStageAuth, fmt.Errorf("服务端未接受用户名密码认证(method=%#x)", rep[1])}
	}

	// RFC 1929：ver=1, ulen, user, plen, pass。
	msg := make([]byte, 0, 3+len(user)+len(pass))
	msg = append(msg, 0x01, byte(len(user)))
	msg = append(msg, user...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, pass...)
	if _, err := conn.Write(msg); err != nil {
		return &probeError{probeStageGreeting, err}
	}
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return &probeError{probeStageGreeting, err}
	}
	if rep[0] != 0x01 || rep[1] != 0x00 {
		return &probeError{probeStageAuth, fmt.Errorf("认证被拒(status=%#x)", rep[1])}
	}
	return nil
}
