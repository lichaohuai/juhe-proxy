package proxy

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Config 是“干净”客户端的全部配置：只有后端 API 地址(非敏感)。
// frps 的 IP / token / signSecret 一律不在客户端，由后端在 /api/provision 时下发。
// frp 客户端已内置在本程序里，不再需要 frpc 路径；老 config.json 里残留的 "frpcPath" 会被忽略。
type Config struct {
	APIURL string `json:"apiURL"` // 发码后端地址，必须是 https://，如 https://api.example.com/api/provision
	// UpdateURL 发布清单地址 (client/latest.json)，用来提示新版本。空 = 不检查。见 update.go。
	// 只来自编译期默认 / 环境变量 JUHE_UPDATE_URL，故意不读 config.json (json:"-")。
	UpdateURL string `json:"-"`
}

// defaultAPIURL 可在编译期通过 -ldflags "-X juheproxy/internal/proxy.defaultAPIURL=..." 注入，
// 这样发布的客户端连 config.json 都不需要，开箱即用。
var defaultAPIURL = ""

// legacyPlainAPIURL 使用文档示例地址，供旧配置迁移测试使用。
const legacyPlainAPIURL = "http://192.0.2.10:8088/api/provision"

func DefaultConfig() Config {
	return Config{APIURL: defaultAPIURL, UpdateURL: defaultUpdateURL}
}

// LoadConfig：JUHE_API_URL 环境变量 > config.json(JUHE_CONFIG/可执行文件目录/.app旁/当前目录) > 编译期默认。
// 更新清单地址：JUHE_UPDATE_URL > 编译期默认 (不读 config.json，见 update.go defaultUpdateURL)。
// 从旧版本一起拷过来的 config.json 里的明文地址(legacyPlainAPIURL)会被换成编译期的 https 地址。
func LoadConfig() Config {
	cfg := DefaultConfig()
	exe, _ := os.Executable()
	for _, p := range candidatePaths(runtime.GOOS, exe, os.Getenv("JUHE_CONFIG")) {
		if data, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(data, &cfg)
			break
		}
	}
	if v := os.Getenv("JUHE_API_URL"); v != "" {
		cfg.APIURL = v
	}
	if v := os.Getenv("JUHE_UPDATE_URL"); v != "" {
		cfg.UpdateURL = v
	}
	cfg.APIURL = strings.TrimSpace(cfg.APIURL)
	cfg.UpdateURL = strings.TrimSpace(cfg.UpdateURL)
	if cfg.APIURL == legacyPlainAPIURL && CheckAPIURL(defaultAPIURL) == nil {
		cfg.APIURL = defaultAPIURL
	}
	return cfg
}

// candidatePaths 按优先级列出 config.json 的位置。
// 「.app 旁边」(可执行文件上三级)只在 macOS 且程序确实在 X.app/Contents/MacOS/ 里时才找：
// 在 Windows 上它会落到盘符根目录或上两级目录(如 D:\config.json)，别人放个文件就能改掉发码地址(审查 W5)。
func candidatePaths(goos, exe, envConfig string) []string {
	var paths []string
	if envConfig != "" {
		paths = append(paths, envConfig)
	}
	if exe != "" {
		dir := filepath.Dir(exe)
		paths = append(paths, filepath.Join(dir, "config.json"))
		if goos == "darwin" && strings.HasSuffix(filepath.ToSlash(dir), ".app/Contents/MacOS") {
			paths = append(paths, filepath.Join(dir, "..", "..", "..", "config.json"))
		}
	}
	paths = append(paths, "config.json")
	return paths
}

func (c Config) Valid() (bool, string) {
	if c.APIURL == "" {
		return false, "未配置后端地址(apiURL)"
	}
	if err := CheckAPIURL(c.APIURL); err != nil {
		return false, err.Error()
	}
	return true, ""
}

var errPlainHTTPAPI = errors.New("后端地址不是 https：发码请求里有本机 ID(相当于线路口令)，响应里有线路口令，客户端拒绝明文传输。请联系提供方更新软件或配置")

// CheckAPIURL 发码地址必须是 https://。唯一例外是本机回环的 http(127.0.0.0/8、::1、localhost)，只给测试用。
// 原因(审查 SEC-2)：请求里的 installId 是粘性租约的唯一凭据、响应里有 frp token / socks5 口令 / leaseToken，
// 而且这些现在是长期不变的——明文被旁路抓到一次，就能长期冒用这台电脑的线路。
func CheckAPIURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return errors.New("后端地址无效(apiURL)")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return errPlainHTTPAPI
	}
	return errors.New("后端地址无效(apiURL)")
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
