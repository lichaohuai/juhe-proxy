//go:build darwin

package main

import (
	"os/exec"
	"strings"
)

// showAlreadyRunning 用 osascript 弹系统提示框(不开主窗口)。
// 双击已在运行的 .app 时 macOS 会直接激活原实例，走到这里的多是同一程序的另一份拷贝。
func showAlreadyRunning(title, msg string) {
	script := `display alert "` + appleScriptEscape(title) + `" message "` + appleScriptEscape(msg) +
		`" as informational buttons {"好"} default button 1`
	_ = exec.Command("osascript", "-e", "activate", "-e", script).Run()
}

func appleScriptEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}
