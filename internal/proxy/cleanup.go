package proxy

import (
	"os"
	"path/filepath"
)

// 旧版(外置 frpc 进程方案)会把内嵌的 frpc 释放到磁盘，并把含 token / socks5 口令的 toml 写进临时目录。
// 现在 frp 客户端内置在进程里，这些文件都没用了，启动时尽力清理一次。

// legacyFrpcNames 是旧版释放 frpc 时用的专属文件名(Windows 带 .exe；其他平台的名字只为保险)。
var legacyFrpcNames = []string{"wxbot-frpc.exe", "wxbot-frpc-2.exe", "wxbot-frpc", "wxbot-frpc-2"}

// MigrateCleanup 尽力清理旧版释放到磁盘的文件，返回实际删掉的路径(用于日志)。所有错误都忽略。
//   - 程序目录：只删我们自己起名的 wxbot-frpc*(.exe) 和它们写到一半的 .part；
//     用户按旧提示自己放的 frpc.exe 绝不碰。
//   - 我们独占的 wxbot-proxy 目录(%LOCALAPPDATA%\wxbot-proxy\bin、%APPDATA%\wxbot-proxy\bin、
//     %TEMP%\wxbot-proxy)：另外删更老版本留下的 frpc / frpc.exe 和所有 *.part，删空后顺手删目录。
//   - 临时目录里的 wxbot-frpc-*.toml：里面有 frp token 和 socks5 口令。
func MigrateCleanup() []string {
	exeDir := ""
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	return migrateCleanup(exeDir, legacyOwnDirs(), os.TempDir())
}

// legacyOwnDirs 是旧版的 frpc 释放目录中由我们独占的那几个(程序目录不算)。
func legacyOwnDirs() []string {
	var dirs []string
	if d, err := os.UserCacheDir(); err == nil { // Windows: %LOCALAPPDATA%
		dirs = append(dirs, filepath.Join(d, StateDirName, "bin"))
	}
	if d, err := os.UserConfigDir(); err == nil { // Windows: %APPDATA%
		dirs = append(dirs, filepath.Join(d, StateDirName, "bin"))
	}
	dirs = append(dirs, filepath.Join(os.TempDir(), StateDirName))
	return dirs
}

func migrateCleanup(exeDir string, ownDirs []string, tempDir string) []string {
	var removed []string
	rm := func(p string) {
		if fi, err := os.Lstat(p); err != nil || fi.IsDir() {
			return
		}
		if os.Remove(p) == nil {
			removed = append(removed, p)
		}
	}
	glob := func(dir, pattern string) {
		matches, _ := filepath.Glob(filepath.Join(dir, pattern))
		for _, m := range matches {
			rm(m)
		}
	}

	if exeDir != "" {
		for _, n := range legacyFrpcNames {
			rm(filepath.Join(exeDir, n))
		}
		// 旧版写入走 CreateTemp(dir, name+".*.part")。程序可能就放在“下载”目录里，
		// 那里的其他 *.part 可能是浏览器正在下载的文件，所以只认我们自己的前缀。
		glob(exeDir, "wxbot-frpc*.part")
	}

	for _, d := range ownDirs {
		if !isOwnLegacyDir(d) {
			continue
		}
		for _, n := range legacyFrpcNames {
			rm(filepath.Join(d, n))
		}
		// 更老版本释放时还没改名，叫 frpc / frpc.exe。只在自有目录里删：
		// 程序目录里的同名文件可能是用户按提示自己放的，绝不碰(上面 exeDir 分支不含这两个名字)。
		rm(filepath.Join(d, "frpc"))
		rm(filepath.Join(d, "frpc.exe"))
		glob(d, "*.part")
		_ = os.Remove(d) // 只有空目录才删得掉；状态目录本身(wxbot-proxy)不在列表里
	}

	if tempDir != "" {
		glob(tempDir, "wxbot-frpc-*.toml")
	}
	return removed
}

// isOwnLegacyDir 只认名字是 wxbot-proxy 或 wxbot-proxy/bin 的目录。
func isOwnLegacyDir(dir string) bool {
	return filepath.Base(dir) == StateDirName || filepath.Base(filepath.Dir(dir)) == StateDirName
}
