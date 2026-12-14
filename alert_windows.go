//go:build windows

package main

import "golang.org/x/sys/windows"

// showAlreadyRunning 用系统 MessageBox 提示(不启动 WebView2，也不开主窗口)。
func showAlreadyRunning(title, msg string) {
	t, err1 := windows.UTF16PtrFromString(title)
	m, err2 := windows.UTF16PtrFromString(msg)
	if err1 != nil || err2 != nil {
		return
	}
	_, _ = windows.MessageBox(0, m, t,
		windows.MB_OK|windows.MB_ICONINFORMATION|windows.MB_SETFOREGROUND|windows.MB_TOPMOST)
}
