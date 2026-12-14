package main

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"juheproxy/internal/proxy"
)

//go:embed all:frontend/dist
var assets embed.FS

// version 可在编译期通过 -ldflags "-X main.version=..." 注入(build-all.sh 默认注入)，
// 随发码请求上报(clientVersion)并显示在诊断信息里。
var version = "dev"

// buildStamp 由 build-all.sh 按目标平台注入, 形如 "wxbot-proxy-build/v2.0.1/windows-amd64"。
// 在诊断信息中显示，供核对版本号和平台
// (-trimpath 构建的 Go 构建信息里不记 -ldflags, 没法从那里读版本号)。
var buildStamp = ""

const appTitle = "wxbot 本地代理"

func main() {
	// 1. 单实例锁：必须在开窗口之前拿到。同一台电脑的两个实例用的是同一个 installId，
	//    会抢同一个端口互相顶掉。第二个实例弹个提示直接退出，不开窗口。
	var notes []string
	lock, err := acquireSingleInstance()
	switch {
	case errors.Is(err, proxy.ErrAlreadyRunning):
		showAlreadyRunning(appTitle, "本软件已在运行，请在任务栏/程序坞中找到它。\n\n如果你正在更新到新版本：请先退出正在运行的旧版本（关闭窗口并确认退出），再打开新版。")
		os.Exit(0)
	case err != nil:
		// 锁不上(目录无权限等)不能挡住用户使用，只记进诊断信息。
		notes = append(notes, "单实例锁不可用: "+proxy.DescribeFSError(err))
	}
	defer lock.Release()

	// 2. 本机身份(installId) + 配置。在开窗口之前准备好 Session，
	//    这样前端第一次调 GetStatus 时就一定有状态可读。
	app := NewApp(proxy.LoadConfig(), proxy.LoadInstallID(), notes)

	err = wails.Run(&options.App{
		Title:  appTitle,
		Width:  420,
		Height: 640, // 顶部出现新版本提示时也放得下代码框和按钮
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 17, G: 24, B: 39, A: 1},
		OnStartup:        app.startup,
		OnBeforeClose:    app.beforeClose,
		OnShutdown:       app.shutdown,
		Bind: []interface{}{
			app,
		},
	})
	if err != nil {
		println("Error:", err.Error())
	}
	runtime.KeepAlive(lock)
}

// acquireSingleInstance 在本机状态目录(wxbot-proxy)下加独占锁。
func acquireSingleInstance() (*proxy.InstanceLock, error) {
	dir, err := proxy.StateDir()
	if err != nil {
		return nil, fmt.Errorf("无法定位本机数据目录: %w", err)
	}
	return proxy.AcquireInstanceLock(dir)
}
