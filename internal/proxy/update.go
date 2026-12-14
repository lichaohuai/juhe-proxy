package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// 更新通知：定期拉一份发布清单(latest.json)，有新版就在界面上提示，用户点「下载新版」用浏览器打开下载地址。
// 只提示、不自动下载替换 —— 没签名的程序自己下载并运行可执行文件，是杀软眼里最典型的木马行为，
// 更新通道被劫持时也只会多一个链接而不是直接装上恶意程序。等有了代码签名再考虑自动更新。

// defaultUpdateURL 编译期注入 (-ldflags "-X juheproxy/internal/proxy.defaultUpdateURL=https://.../client/latest.json")。
// 空 = 不检查更新 (开发构建)。只能被环境变量 JUHE_UPDATE_URL 覆盖 (测试用); 不读 config.json ——
// 用户现在会直接在「下载」目录里运行新版, 那里被人塞一个 config.json 就能把更新提示指到别处。
var defaultUpdateURL = ""

const (
	updateTimeout  = 15 * time.Second
	updateBodyMax  = 64 << 10
	updateNotesMax = 400 // 字符; 界面上只放得下几行
)

// ReleaseManifest 是服务器上 client/latest.json 的内容。
type ReleaseManifest struct {
	Version    string            `json:"version"`              // 最新版本, 如 "2.0.1"
	MinVersion string            `json:"minVersion,omitempty"` // 低于它的客户端显示「必须更新」
	Notes      string            `json:"notes,omitempty"`      // 更新说明, 可多行
	Published  string            `json:"published,omitempty"`
	Downloads  map[string]string `json:"downloads,omitempty"` // "windows-amd64" / "darwin-arm64" / "darwin-amd64" → 安装包地址
	Page       string            `json:"page,omitempty"`      // 下载页, 没有本平台安装包时打开它
}

// UpdateInfo 是给界面用的结论。
type UpdateInfo struct {
	Latest   string `json:"latest"`
	Notes    string `json:"notes"`
	URL      string `json:"url"`      // 本平台安装包 (或下载页); 已校验: https、与清单同域名、只有路径 (+ 简单锚点)
	Site     string `json:"site"`     // 下载站点域名: 浏览器没打开时让用户手动访问
	Required bool   `json:"required"` // 当前版本低于 minVersion
}

// CheckUpdate 拉清单并和当前版本比较。available=false 表示已是最新 (或当前是开发构建, 不提示)。
// hc 为 nil 时用默认客户端 (15s 超时)。跳转同样受 https / 同域名约束 (withSafeRedirect)。
func CheckUpdate(ctx context.Context, hc *http.Client, manifestURL, current, goos, goarch string) (info UpdateInfo, available bool, err error) {
	manifestURL = strings.TrimSpace(manifestURL)
	if err := CheckAPIURL(manifestURL); err != nil {
		return UpdateInfo{}, false, fmt.Errorf("更新地址无效: %w", err)
	}
	cur, ok := parseVersion(current)
	if !ok {
		return UpdateInfo{}, false, nil // "dev" 等开发构建: 不提示
	}
	if hc == nil {
		hc = &http.Client{Timeout: updateTimeout}
	}
	hc = withSafeRedirect(hc)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return UpdateInfo{}, false, err
	}
	req.Header.Set("User-Agent", provisionUAPrefix+current+" ("+goos+"/"+goarch+")")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := hc.Do(req)
	if err != nil {
		return UpdateInfo{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return UpdateInfo{}, false, fmt.Errorf("更新清单 HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, updateBodyMax+1))
	if err != nil {
		return UpdateInfo{}, false, err
	}
	if len(raw) > updateBodyMax {
		return UpdateInfo{}, false, errors.New("更新清单过大")
	}
	var m ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return UpdateInfo{}, false, fmt.Errorf("更新清单解析失败: %w", err)
	}
	latest, ok := parseVersion(m.Version)
	if !ok {
		return UpdateInfo{}, false, fmt.Errorf("更新清单版本号无效: %q", clip(m.Version, 32))
	}
	required := false
	if strings.TrimSpace(m.MinVersion) != "" {
		minV, ok := parseVersion(m.MinVersion)
		if !ok {
			return UpdateInfo{}, false, fmt.Errorf("更新清单最低版本无效: %q", clip(m.MinVersion, 32))
		}
		if compareVersion(minV, latest) > 0 {
			// 发布写错 (最低版本比最新版还高): 不能让所有人 (含已是最新的) 挂一个关不掉的「必须更新」
			return UpdateInfo{}, false, fmt.Errorf("更新清单最低版本 %s 高于最新版本 %s", canonicalVersion(minV), canonicalVersion(latest))
		}
		required = compareVersion(cur, minV) < 0
	}
	if compareVersion(latest, cur) <= 0 {
		return UpdateInfo{}, false, nil // 已是最新 (或清单回退到了更老的版本: 不提示降级)
	}
	// 以最终地址 (跟过跳转后) 的域名为准: 下载链接只能指向清单所在的站点
	base := resp.Request.URL
	dl := ""
	for _, cand := range []string{m.Downloads[goos+"-"+goarch], m.Page} {
		if u, ok := sameSiteURL(base, cand); ok {
			dl = u
			break
		}
	}
	if dl == "" {
		return UpdateInfo{}, false, fmt.Errorf("更新清单里没有 %s-%s 可用的下载地址", goos, goarch)
	}
	return UpdateInfo{Latest: canonicalVersion(latest), Notes: cleanNotes(m.Notes), URL: dl, Site: base.Hostname(), Required: required}, true, nil
}

var (
	// 交给系统浏览器 (Windows ShellExecute / macOS open) 的地址只允许这些字符: 没有空格、引号、& 等
	safeURLChars = regexp.MustCompile(`^[A-Za-z0-9._~:/%#-]+$`)
	safeFragment = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`) // 下载页锚点, 如 #darwin-arm64
)

// ValidateUpdateURL 打开浏览器前再核一次: https(或本机回环 http, 仅测试)、不带账号密码 / 查询串、字符白名单。
func ValidateUpdateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || !safeURLChars.MatchString(raw) ||
		(u.Fragment != "" && !safeFragment.MatchString(u.Fragment)) {
		return errors.New("下载地址无效")
	}
	return CheckAPIURL(raw)
}

// sameSiteURL: 相对地址按清单地址解析; 结果必须 https(或回环 http)、与清单同域名同端口、不带账号密码和查询串,
// 按「协议 + 域名 + 转义后的路径 (+ 简单锚点)」重新拼出来, 再过一遍 ValidateUpdateURL。
func sameSiteURL(base *url.URL, raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || base == nil {
		return "", false
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	u := base.ResolveReference(ref)
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || !strings.EqualFold(u.Hostname(), base.Hostname()) || u.Port() != base.Port() {
		return "", false
	}
	if u.Fragment != "" && !safeFragment.MatchString(u.Fragment) {
		return "", false
	}
	clean := (&url.URL{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Host), Path: u.Path, RawPath: u.RawPath, Fragment: u.Fragment}).String()
	if ValidateUpdateURL(clean) != nil {
		return "", false
	}
	return clean, true
}

// parseVersion 解析 "2.0.1" / "v2.0.1" (1~4 段纯数字)。其它 (含 "dev"、预发布后缀) 一律无效。
func parseVersion(s string) ([]int, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return nil, false
	}
	out := make([]int, 0, 4)
	for _, p := range parts {
		if p == "" || len(p) > 6 {
			return nil, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strings.TrimLeft(p, "0123456789") != "" {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// compareVersion: 缺的段按 0 (2.0 == 2.0.0)。
func compareVersion(a, b []int) int {
	for i := 0; i < 4; i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func canonicalVersion(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

// cleanNotes: 去掉控制字符 (保留换行), 截断到 updateNotesMax 个字符。界面按纯文本显示。
func cleanNotes(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r != '\n' && unicode.IsControl(r) {
			continue
		}
		if n >= updateNotesMax {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
