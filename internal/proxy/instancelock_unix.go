//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

package proxy

import (
	"errors"
	"os"
	"syscall"
)

// flock 锁跟随打开的文件描述，进程退出时内核自动释放。
func lockFile(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return errLockHeld
	}
	return err
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
