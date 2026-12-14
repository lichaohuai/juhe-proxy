//go:build windows

package proxy

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockOverlapped 锁的是文件内容之外的一个字节(偏移 4GiB，文件末尾之后加锁是允许的)。
// Windows 的字节区间锁是强制锁：锁住第 0 字节时，别的句柄(包括本进程另开的)都读不了写在那里的 pid，
// `type instance.lock` 会报错(审查 W3)。
func lockOverlapped() *windows.Overlapped {
	return &windows.Overlapped{OffsetHigh: 1}
}

// LockFileEx 锁跟随文件句柄，进程退出时系统自动释放。
func lockFile(f *os.File) error {
	ol := lockOverlapped()
	err := windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, ol)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
		return errLockHeld
	}
	return err
}

func unlockFile(f *os.File) error {
	ol := lockOverlapped()
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
