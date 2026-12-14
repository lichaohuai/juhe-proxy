package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"
)

// FrpcParams 是后端下发、用于建立隧道的 frp 参数(不含 signSecret)。
type FrpcParams struct {
	ServerAddr string `json:"serverAddr"`
	ServerPort int    `json:"serverPort"`
	Token      string `json:"token"`
	RemotePort int    `json:"remotePort"`
	Socks5User string `json:"socks5User"`
	Socks5Pass string `json:"socks5Pass"`
	// LeaseToken 是粘性租约的随机令牌(32 hex)；老后端 / 非粘性分配为空。
	// 非空时放进 frp 代理的 metadatas["lease"]，frps 的 NewProxy 插件据此校验端口归属。
	LeaseToken string `json:"leaseToken,omitempty"`
}

// LeaseInfo 是后端对这次分配的说明(老后端不返回，全为 false)。
type LeaseInfo struct {
	Sticky   bool `json:"sticky"`   // 按 installId 固定的租约：端口/账号/代码跨重启不变
	New      bool `json:"new"`      // 本次新建的租约(第一次用，或 rotate 换了端口)
	PortBusy bool `json:"portBusy"` // 服务端看到这个端口仍被占着(多半是上次残留的连接还没过期)
}

// ProvisionRequest 是 POST /api/provision 的请求体。
type ProvisionRequest struct {
	License       string `json:"license"`
	Client        string `json:"client"`    // 老的 12 位主机名哈希，只用于后端排查
	InstallID     string `json:"installId"` // 32 位小写 hex，本机持久化的随机 ID，粘性租约的键
	Rotate        bool   `json:"rotate"`    // true = 当前端口在服务端确实被占时换一个端口(账号密码/令牌一并换新，代码会变)
	ClientVersion string `json:"clientVersion"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
}

type provisionResp struct {
	OK    bool        `json:"ok"`
	Error string      `json:"error"`
	Code  string      `json:"code"`
	Frpc  *FrpcParams `json:"frpc"`
	Lease *LeaseInfo  `json:"lease"`
}

// Lease 是一次成功发码的结果：隧道参数 + 给 wxbot 粘贴的代码。
type Lease struct {
	Params FrpcParams
	Code   string
	Info   LeaseInfo
}

// ProvisionError 是发码失败的分类结果，Session 据此决定重试还是停下来等用户处理。
type ProvisionError struct {
	Kind   ErrKind // ErrKindNetwork(可重试) / ErrKindLicense / ErrKindRejected / ErrKindConfig
	Status int     // HTTP 状态码；没拿到响应时为 0
	Msg    string  // 给用户看的说明
	Err    error   // 底层错误(可能为 nil)
	// ServerBusy：服务器连上了、而且自己说明了暂时分配不了(5xx/429 带 JSON error，比如端口池满、限流)。
	// 仍然自动重试，但界面不能再提示"检查本机网络"(审查 F2)。
	ServerBusy bool
}

func (e *ProvisionError) Error() string { return e.Msg }
func (e *ProvisionError) Unwrap() error { return e.Err }

// Retryable 为 true 表示网络 / 后端临时故障，稍后重试可能恢复。
func (e *ProvisionError) Retryable() bool { return e.Kind == ErrKindNetwork }

const (
	provisionTimeout  = 12 * time.Second
	provisionBodyMax  = 1 << 20
	provisionUAPrefix = "wxbot-proxy/"
)

// ProvisionLease 凭授权码 / installId 向后端换取隧道参数和代码。
// 网络错误、超时、HTTP 5xx/408/429 归为可重试(ErrKindNetwork)；401/403 归为授权问题(ErrKindLicense)；
// 其余 ok:false 归为 ErrKindRejected(比如 rotate 被拒)。ctx 被取消时原样返回 ctx.Err()。
// apiURL 必须是 https://(本机回环 http 除外，见 CheckAPIURL)，否则不发请求、直接返回 ErrKindConfig。
func ProvisionLease(ctx context.Context, hc *http.Client, apiURL string, req ProvisionRequest) (Lease, error) {
	if strings.TrimSpace(apiURL) == "" {
		return Lease{}, &ProvisionError{Kind: ErrKindConfig, Msg: "未配置后端地址(apiURL)"}
	}
	if err := CheckAPIURL(apiURL); err != nil {
		return Lease{}, &ProvisionError{Kind: ErrKindConfig, Msg: err.Error(), Err: err}
	}
	if hc == nil {
		hc = &http.Client{Timeout: provisionTimeout}
	}
	hc = withSafeRedirect(hc)
	if req.OS == "" {
		req.OS = runtime.GOOS
	}
	if req.Arch == "" {
		req.Arch = runtime.GOARCH
	}
	body, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return Lease{}, &ProvisionError{Kind: ErrKindConfig, Msg: "后端地址无效(apiURL)", Err: err}
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("User-Agent", provisionUAPrefix+req.ClientVersion+" ("+req.OS+"/"+req.Arch+")")

	resp, err := hc.Do(hreq)
	if err != nil {
		if ctx.Err() != nil {
			return Lease{}, ctx.Err()
		}
		return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Msg: fmt.Sprintf("连接后端失败: %v", err), Err: err}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, provisionBodyMax))
	if err != nil {
		if ctx.Err() != nil {
			return Lease{}, ctx.Err()
		}
		return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Status: resp.StatusCode,
			Msg: fmt.Sprintf("读取后端响应失败(HTTP %d): %v", resp.StatusCode, err), Err: err}
	}
	var pr provisionResp
	decodeErr := json.Unmarshal(raw, &pr)

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		msg := strings.TrimSpace(pr.Error)
		if decodeErr != nil || msg == "" {
			// provisiond 自己拒绝时一律带 JSON error。没带 = 前面的网关 / 防火墙 / WAF 挡的(nginx 的 403 页),
			// 不是授权问题: 当网络问题后台一直重试, 别停在「授权无效」。
			return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Status: resp.StatusCode,
				Msg: fmt.Sprintf("发码服务器暂时拒绝访问(HTTP %d)", resp.StatusCode)}
		}
		return Lease{}, &ProvisionError{Kind: ErrKindLicense, Status: resp.StatusCode, Msg: msg}
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests:
		msg := strings.TrimSpace(pr.Error)
		explained := decodeErr == nil && msg != ""
		if !explained {
			msg = fmt.Sprintf("后端暂时不可用(HTTP %d)", resp.StatusCode)
		}
		return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Status: resp.StatusCode, Msg: msg, ServerBusy: explained}
	case decodeErr != nil:
		// 常见于强制门户/运营商劫持返回了一张 HTML：当成网络问题，稍后重试。
		return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Status: resp.StatusCode,
			Msg: fmt.Sprintf("后端响应解析失败(HTTP %d)", resp.StatusCode), Err: decodeErr}
	case !pr.OK:
		msg := strings.TrimSpace(pr.Error)
		if msg == "" {
			msg = fmt.Sprintf("后端拒绝(HTTP %d)", resp.StatusCode)
		}
		return Lease{}, &ProvisionError{Kind: ErrKindRejected, Status: resp.StatusCode, Msg: msg}
	}

	if pr.Frpc == nil || pr.Frpc.ServerAddr == "" || pr.Frpc.ServerPort <= 0 || pr.Frpc.RemotePort <= 0 {
		return Lease{}, &ProvisionError{Kind: ErrKindNetwork, Status: resp.StatusCode, Msg: "后端返回的线路参数不完整"}
	}
	l := Lease{Params: *pr.Frpc, Code: pr.Code}
	if pr.Lease != nil {
		l.Info = *pr.Lease
	}
	return l, nil
}

// Provision 是旧签名：只带老的 client 字段(不带 installId)，拿到的是非粘性的随机分配。
// 新代码请用 Session(内部走 ProvisionLease)。
func Provision(apiURL, license, clientID string) (FrpcParams, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), provisionTimeout)
	defer cancel()
	l, err := ProvisionLease(ctx, nil, apiURL, ProvisionRequest{License: license, Client: clientID})
	if err != nil {
		var pe *ProvisionError
		if errors.As(err, &pe) {
			return FrpcParams{}, "", pe
		}
		return FrpcParams{}, "", fmt.Errorf("连接后端失败: %w", err)
	}
	return l.Params, l.Code, nil
}

// withSafeRedirect 复制一份 client, 让跳转也守住 CheckAPIURL(https 或本机回环)且不离开原域名。
// CheckAPIURL 只校验第一跳; 被跳到明文或别的域名, 请求里的本机 ID 和响应里的线路口令就会外泄。
// 拒绝跳转时 hc.Do 返回错误 → ErrKindNetwork, 照常后台重试。不改调用方传进来的 client。
func withSafeRedirect(hc *http.Client) *http.Client {
	c := *hc
	next := hc.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := CheckAPIURL(req.URL.String()); err != nil {
			return err
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return fmt.Errorf("发码请求被跳转到了别的域名(%s)，已拒绝", req.URL.Hostname())
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("跳转次数过多")
		}
		return nil
	}
	return &c
}
