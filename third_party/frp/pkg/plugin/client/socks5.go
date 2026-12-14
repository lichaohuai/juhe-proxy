// Copyright 2017 fatedier, fatedier@gmail.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !frps

package plugin

import (
	"context"
	"io"
	"log"
	"net"
	"sync"

	gosocks5 "github.com/armon/go-socks5"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func init() {
	Register(v1.PluginSocks5, NewSocks5Plugin)
}

type Socks5Plugin struct {
	Server *gosocks5.Server

	// juhe-proxy patch: 记下所有经本插件拨出的目标连接, Close() 时一并关掉。
	// 上游 Close() 什么也不做; go-socks5 在客户端一侧 EOF 时只对目标做 CloseWrite 然后一直等目标先说话/先关,
	// 本应用把 frp 跑在 GUI 进程里, 每次「停止」/ 重连都会留下 goroutine + 目标 socket 直到对端动作 (审查 F2)。
	mu      sync.Mutex
	targets map[*trackedConn]struct{}
	closed  bool
}

func NewSocks5Plugin(options v1.ClientPluginOptions) (p Plugin, err error) {
	opts := options.(*v1.Socks5PluginOptions)

	sp := &Socks5Plugin{targets: map[*trackedConn]struct{}{}}
	cfg := &gosocks5.Config{
		Logger: log.New(io.Discard, "", log.LstdFlags),
		Dial:   sp.dial, // juhe-proxy patch: 跟踪目标连接 (行为同 go-socks5 默认的 net.Dial)
	}
	if opts.Username != "" || opts.Password != "" {
		cfg.Credentials = gosocks5.StaticCredentials(map[string]string{opts.Username: opts.Password})
	}
	sp.Server, err = gosocks5.New(cfg)
	p = sp
	return
}

func (sp *Socks5Plugin) Handle(conn io.ReadWriteCloser, realConn net.Conn, _ *ExtraInfo) {
	defer conn.Close()
	wrapConn := netpkg.WrapReadWriteCloserToConn(conn, realConn)
	_ = sp.Server.ServeConn(wrapConn)
}

func (sp *Socks5Plugin) Name() string {
	return v1.PluginSocks5
}

// Close juhe-proxy patch: 关掉所有还开着的目标连接 (上游是空函数)。之后再拨号的一律失败。
func (sp *Socks5Plugin) Close() error {
	sp.mu.Lock()
	sp.closed = true
	targets := sp.targets
	sp.targets = map[*trackedConn]struct{}{}
	sp.mu.Unlock()
	for c := range targets {
		_ = c.Conn.Close()
	}
	return nil
}

// dial juhe-proxy patch: 与 go-socks5 默认拨号相同 (net.Dial), 只是把连接记下来。
func (sp *Socks5Plugin) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c, owner: sp}
	sp.mu.Lock()
	if sp.closed {
		sp.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	sp.targets[tc] = struct{}{}
	sp.mu.Unlock()
	return tc, nil
}

// trackedConn 目标连接: Close 时从插件的集合里摘掉; 保留 CloseWrite (go-socks5 半关时用它)。
type trackedConn struct {
	net.Conn
	owner *Socks5Plugin
	once  sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.owner.mu.Lock()
		delete(c.owner.targets, c)
		c.owner.mu.Unlock()
	})
	return c.Conn.Close()
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
