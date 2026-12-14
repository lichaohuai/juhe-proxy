package proxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// ErrAlreadyRunning 表示本机已经有一个实例持有单实例锁。
var ErrAlreadyRunning = errors.New("本软件已在运行，请在任务栏/程序坞中找到它")

// errLockHeld 由各平台 lockFile 返回，表示锁被别的进程持有。
var errLockHeld = errors.New("lock held")

const instanceLockName = "instance.lock"

// InstanceLock 是 <状态目录>/instance.lock 上的独占锁。
// 同一个 installId 的两个实例会抢同一个端口互相顶掉，所以同一台电脑只允许跑一个。
// 进程无论怎么退出(包括崩溃 / 被杀)，操作系统都会释放锁，不会留下“僵尸锁”。
type InstanceLock struct {
	f    *os.File
	path string
}

// AcquireInstanceLock 非阻塞地获取单实例锁；已被占用时返回 ErrAlreadyRunning。
func AcquireInstanceLock(dir string) (*InstanceLock, error) {
	if dir == "" {
		return nil, errors.New("状态目录为空")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, instanceLockName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		if errors.Is(err, errLockHeld) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("加单实例锁失败: %w", err)
	}
	// 写入 pid 只为排查方便；锁本身不依赖文件内容。
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return &InstanceLock{f: f, path: path}, nil
}

// Path 返回锁文件路径。
func (l *InstanceLock) Path() string { return l.path }

// Release 释放锁。锁文件本身保留(删除锁文件会引入新的竞争)。
func (l *InstanceLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := unlockFile(l.f)
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	l.f = nil
	return err
}
