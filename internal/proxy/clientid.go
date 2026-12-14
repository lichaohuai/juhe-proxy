package proxy

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// 读写 client.json 时的短暂重试(审查 W4)：Windows 上刚落盘/刚关闭的文件常被杀毒软件实时扫描占着
// (ERROR_SHARING_VIOLATION / ERROR_ACCESS_DENIED / ERROR_LOCK_VIOLATION)，几百毫秒后就好。
// 不重试的话这一整次运行都只能用临时 ID。测试可替换。
var (
	fsRetryAttempts = 5
	fsRetryDelay    = 200 * time.Millisecond
	readFileFn      = os.ReadFile
	renameFn        = os.Rename
)

// retryFS 最多 fsRetryAttempts 次，直到 op 成功或 retry(err) 为 false。
func retryFS(op func() error, retry func(error) bool) error {
	var err error
	for i := 0; i < fsRetryAttempts; i++ {
		if err = op(); err == nil || !retry(err) {
			return err
		}
		if i < fsRetryAttempts-1 {
			time.Sleep(fsRetryDelay)
		}
	}
	return err
}

// DescribeFSError 把文件错误说成「操作 文件名: 原因」，不带完整路径——Windows 上路径里有用户名
// (C:\Users\<名字>\AppData\...)，而这些文字会进诊断信息被发给技术支持(审查 W6)。
func DescribeFSError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Sprintf("%s %s: %v", pe.Op, filepath.Base(pe.Path), pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return fmt.Sprintf("%s %s: %v", le.Op, filepath.Base(le.New), le.Err)
	}
	return err.Error()
}

// installId：每台电脑一个、持久保存的随机 ID，是后端粘性租约的键
// (同一个 installId → 同一个端口 / 账号 / 代码，重开软件也不变)。
//
// 放在“本机”目录而不是程序旁边：把程序文件夹拷到别的电脑不会连身份一起拷走。
// Windows 用 %LOCALAPPDATA%(不随域漫游配置同步到其他电脑)。

const (
	// StateDirName 是本机状态目录名，和旧版释放 frpc 用的目录同名(产品名 wxbot 本地代理)。
	StateDirName = "wxbot-proxy"

	clientFileName    = "client.json"
	clientFileVersion = 1

	// 环境变量覆盖：测试 / 冒烟用。
	envStateDir  = "JUHE_STATE_DIR"
	envInstallID = "JUHE_INSTALL_ID"
)

type clientFile struct {
	Version   int    `json:"version"`
	InstallID string `json:"installId"`
	CreatedAt string `json:"createdAt"`
}

// InstallIdentity 是 LoadInstallID 的结果。
type InstallIdentity struct {
	ID        string // 32 位小写 hex
	Dir       string // 本机状态目录(可能为空：连目录都定位不到)
	Persisted bool   // true = 已经稳定保存在 client.json 里(或来自环境变量覆盖)
	Created   bool   // true = 本次新生成
	Warning   string // 非空 = 需要提示用户(没能保存 / 文件损坏已重建)，重开软件后端口可能变化
}

// Short 返回 ID 前 8 位，给界面 / 诊断信息用(完整 ID 相当于线路口令，不外露)。
func (id InstallIdentity) Short() string { return shortID(id.ID) }

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// StateDir 返回本机状态目录(不创建)：
//   - JUHE_STATE_DIR 环境变量优先；
//   - Windows: %LOCALAPPDATA%\wxbot-proxy (os.UserCacheDir)；
//   - macOS:   ~/Library/Application Support/wxbot-proxy (os.UserConfigDir)；
//   - 其他:    $XDG_CONFIG_HOME/wxbot-proxy 或 ~/.config/wxbot-proxy (os.UserConfigDir)。
func StateDir() (string, error) {
	if d := strings.TrimSpace(os.Getenv(envStateDir)); d != "" {
		return d, nil
	}
	return stateDirFor(runtime.GOOS, os.UserCacheDir, os.UserConfigDir)
}

func stateDirFor(goos string, cacheDir, configDir func() (string, error)) (string, error) {
	pick := configDir
	if goos == "windows" {
		pick = cacheDir // %LOCALAPPDATA%：不漫游
	}
	base, err := pick()
	if err != nil {
		return "", err
	}
	if base == "" {
		return "", errors.New("无法定位用户目录")
	}
	return filepath.Join(base, StateDirName), nil
}

// LoadInstallID 读取本机 installId，没有就生成并保存到 <StateDir>/client.json。
//   - 文件不存在 → 生成并原子写入(目录 0700，文件 0600)；
//   - 文件损坏 → 旧文件改名为 client.json.bak，重新生成；
//   - 其他读错误(权限等) → 不覆盖原文件，本次用内存里的临时 ID 并给出 Warning；
//   - JUHE_INSTALL_ID 环境变量可直接指定(测试 / 冒烟用)。
func LoadInstallID() InstallIdentity {
	if v := strings.TrimSpace(os.Getenv(envInstallID)); v != "" {
		if id, ok := NormalizeInstallID(v); ok {
			return InstallIdentity{ID: id, Persisted: true}
		}
		ident := memoryIdentity("", fmt.Sprintf("环境变量 %s 不是合法的 32 位 hex，已忽略，本次使用临时 ID。", envInstallID))
		return ident
	}
	dir, err := StateDir()
	if err != nil {
		return memoryIdentity("", "无法定位本机数据目录，本次使用临时 ID，重开软件后端口可能变化。")
	}
	return loadOrCreateInstallID(dir)
}

func loadOrCreateInstallID(dir string) InstallIdentity {
	path := filepath.Join(dir, clientFileName)
	var data []byte
	err := retryFS(func() (e error) { data, e = readFileFn(path); return e },
		func(e error) bool { return !errors.Is(e, fs.ErrNotExist) })
	switch {
	case err == nil:
		var f clientFile
		if json.Unmarshal(data, &f) == nil {
			if id, ok := NormalizeInstallID(f.InstallID); ok {
				return InstallIdentity{ID: id, Dir: dir, Persisted: true}
			}
		}
		// 内容坏了：留一份 .bak 方便排查，再重新生成。
		bak := path + ".bak"
		if rerr := os.Rename(path, bak); rerr != nil {
			_ = os.WriteFile(bak, data, 0o600)
		}
		ident := createInstallID(dir, path)
		if ident.Warning == "" {
			ident.Warning = "本机客户端 ID 文件已损坏，已重新生成(旧文件保存为 client.json.bak)，线路端口可能变化，需要重新粘贴代码。"
		}
		return ident
	case errors.Is(err, fs.ErrNotExist):
		return createInstallID(dir, path)
	default:
		// 读不了(权限 / 被占用 / 安全软件拦截)：绝不静默重建覆盖，否则会把用户的固定端口丢掉。
		return memoryIdentity(dir, fmt.Sprintf("无法读取本机客户端 ID(%s)，本次使用临时 ID，重开软件后端口可能变化。", DescribeFSError(err)))
	}
}

func createInstallID(dir, path string) InstallIdentity {
	id := newInstallID()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return memoryIdentityWith(id, dir, "无法保存客户端 ID，重开软件后端口可能变化。")
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700) // 目录可能是旧版本建的，尽力收紧
	}
	data, _ := json.MarshalIndent(clientFile{
		Version:   clientFileVersion,
		InstallID: id,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}, "", "  ")
	if err := writeFileAtomic(path, append(data, '\n'), 0o600); err != nil {
		return memoryIdentityWith(id, dir, "无法保存客户端 ID，重开软件后端口可能变化。")
	}
	return InstallIdentity{ID: id, Dir: dir, Persisted: true, Created: true}
}

func memoryIdentity(dir, warning string) InstallIdentity {
	return memoryIdentityWith(newInstallID(), dir, warning)
}

func memoryIdentityWith(id, dir, warning string) InstallIdentity {
	return InstallIdentity{ID: id, Dir: dir, Created: true, Warning: warning}
}

// newInstallID 生成 128 位随机 ID(32 位小写 hex)。
func newInstallID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败意味着系统熵源不可用，退回可预测 ID 会导致多台机器撞同一租约，宁可直接失败。
		panic("crypto/rand 不可用: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// NormalizeInstallID 接受 32 位 hex(大小写均可)或带连字符的 UUID，统一成 32 位小写 hex。
func NormalizeInstallID(s string) (string, bool) {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	if len(s) != 32 {
		return "", false
	}
	allZero := true
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return "", false
		}
		if c != '0' {
			allZero = false
		}
	}
	if allZero {
		return "", false
	}
	return s, true
}

// LegacyClientID 是老版本发给后端的 client 字段：主机名 sha1 的前 12 位 hex。
// 主机名常见重名(MacBook-Pro 之类)，只能用于后端排查，不能当身份。
func LegacyClientID() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}
	sum := sha1.Sum([]byte(h))
	return hex.EncodeToString(sum[:])[:12]
}

// writeFileAtomic 以“同目录临时文件 + fsync + rename”方式写文件，崩溃时不会留下半截内容。
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(perm); err != nil && runtime.GOOS != "windows" {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := retryFS(func() error { return renameFn(name, path) }, func(error) bool { return true }); err != nil {
		os.Remove(name)
		return err
	}
	if runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return nil
}
