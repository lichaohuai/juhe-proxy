//go:build !windows && !darwin && !linux && !freebsd && !openbsd && !netbsd && !dragonfly

package proxy

import "os"

// 其他平台不是发布目标，不加锁。
func lockFile(*os.File) error   { return nil }
func unlockFile(*os.File) error { return nil }
