package main

import (
	"context"
	"fmt"
	mrand "math/rand"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"juheproxy/internal/proxy"
)

// statusEvent 是推给前端的状态事件名，前端用 window.runtime.EventsOn 订阅。
const statusEvent = "proxy:status"

// App 是 Wails 后端，前端通过 window.go.main.App.* 调用这里的方法。
//
// 隧道本身由 proxy.Session 守护(断线自动重连、发码服务器连不上就带退避一直重试)，
// App 只负责：开机自启、把状态推给前端、按钮、复制代码、诊断信息、退出确认。
type App struct {
	cfg     proxy.Config
	ident   proxy.InstallIdentity
	session *proxy.Session

	// emit 把状态推给前端，clipboard 写剪贴板；startup 时默认接到 Wails runtime，测试可替换。
	emit      func(Status)
	clipboard func(string) error
	cleanup   func() []string // 清理旧版遗留文件，默认 proxy.MigrateCleanup(测试替换，免得碰真实用户目录)

	mu     sync.Mutex
	notes  []string      // 启动过程中值得记下的事(诊断信息用)
	stop   chan struct{} // 关闭推送 goroutine
	closed bool

	kick chan struct{} // 状态变化信号(容量 1：多次变化合并成一次推送，推的永远是最新快照)

	// 更新通知 (internal/proxy/update.go)：定期查发布清单，有新版在界面顶部提示，点「下载新版」用浏览器打开。
	openURL         func(string)                                          // startup 时接到系统浏览器，测试可替换
	checkUpdate     func(context.Context) (proxy.UpdateInfo, bool, error) // 默认 proxy.CheckUpdate，测试可替换
	updateFirst     time.Duration                                         // 启动后多久第一次检查
	updateEvery     time.Duration                                         // 成功后多久再查 (加 0~10% 抖动)
	updateRetry     time.Duration                                         // 失败后多久重试
	update          *proxy.UpdateInfo                                     // 最近一次结论; nil = 已是最新 / 还没查到
	updateErr       string
	updateChecked   time.Time
	updateDismissed string // 用户点过「稍后」的版本：本次运行不再提示它 (必须更新的不能忽略)
}

// NewApp 创建 App 和(处于 idle 的)隧道守护，不做任何网络操作。
func NewApp(cfg proxy.Config, ident proxy.InstallIdentity, notes []string) *App {
	a := &App{
		cfg:     cfg,
		ident:   ident,
		notes:   append([]string(nil), notes...),
		kick:    make(chan struct{}, 1),
		cleanup: proxy.MigrateCleanup,

		updateFirst: 5 * time.Second,
		updateEvery: 6 * time.Hour,
		updateRetry: 30 * time.Minute,
	}
	a.checkUpdate = func(ctx context.Context) (proxy.UpdateInfo, bool, error) {
		return proxy.CheckUpdate(ctx, nil, a.cfg.UpdateURL, version, goruntime.GOOS, goruntime.GOARCH)
	}
	if ident.Warning != "" {
		a.notes = append(a.notes, "本机 ID: "+ident.Warning)
	}
	// 本机 ID 没能保存(目录不可写 / 读不了 client.json)时 ident.ID 是本次启动的临时随机 ID，照样带上去领租约：
	// 2.x 的发码服务(stickyOnly)不再接受不带 installId 的老式发码。代价是每次启动各占一条租约(端口/代码每次变，
	// 界面已有提示)，服务端靠租约闲置淘汰回收(审查 SEC-1 的顾虑)；这种机器极少。
	a.session = proxy.NewSession(proxy.Options{
		APIURL:        cfg.APIURL,
		InstallID:     ident.ID,
		ClientVersion: version,
		// OnChange 在守护 goroutine 里同步执行，这里只发个信号，真正的推送在 emitLoop 里做，
		// 绝不让守护等界面线程(否则退出时 Stop 可能和界面线程互等)。
		OnChange: func(proxy.Status) { a.signal() },
	})
	return a
}

// startup：接上 Wails runtime，已配置就自动启动(打开即用)，再顺手清理旧版遗留文件。
// Wails 在单独的 goroutine 里调用它，和窗口加载并行。
func (a *App) startup(ctx context.Context) {
	stop := make(chan struct{})
	a.mu.Lock()
	a.stop = stop
	if a.emit == nil {
		a.emit = func(st Status) { wruntime.EventsEmit(ctx, statusEvent, st) }
	}
	if a.clipboard == nil {
		a.clipboard = func(text string) error { return wruntime.ClipboardSetText(ctx, text) }
	}
	if a.openURL == nil {
		a.openURL = func(u string) { wruntime.BrowserOpenURL(ctx, u) }
	}
	a.mu.Unlock()
	go a.emitLoop(stop)
	if a.cfg.UpdateURL != "" {
		go a.updateLoop(stop)
	}

	if ok, _ := a.cfg.Valid(); ok {
		a.session.Start()
	}
	a.signal() // 前端可能已经加载完：主动推一次当前状态

	// 旧版(外置 frpc)释放到磁盘的 frpc 和写着口令的临时 toml。只记文件名，不记完整路径(含用户名)。
	if removed := a.cleanup(); len(removed) > 0 {
		names := make([]string, 0, len(removed))
		for _, p := range removed {
			names = append(names, filepath.Base(p))
		}
		a.addNote("已清理旧版遗留文件: " + strings.Join(names, ", "))
	}
}

// shutdown：停止推送，优雅关闭隧道(frps 会立即释放端口)。
func (a *App) shutdown(ctx context.Context) {
	a.mu.Lock()
	a.closed = true
	stop := a.stop
	a.stop = nil
	a.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	a.session.Stop()
}

// beforeClose：隧道还在工作(或正在自动重连)时，关窗口前确认一下。返回 true = 取消关闭。
func (a *App) beforeClose(ctx context.Context) (prevent bool) {
	if !needsCloseConfirm(a.session.Snapshot().State) {
		return false
	}
	res, err := wruntime.MessageDialog(ctx, closeDialogOptions(goruntime.GOOS))
	if err != nil {
		return false // 弹不出确认框就按用户的意思直接退出
	}
	return keepOpen(res)
}

const (
	closeTitle   = "退出 wxbot 本地代理？"
	closeMessage = "退出后隧道会立即断开，正在使用本机出口的 wxbot 账号将连不上。想让它在后台继续工作，请最小化窗口。确定退出吗？"
	closeQuitBtn = "退出"
	closeKeepBtn = "取消"
)

// needsCloseConfirm：idle(没启动 / 已停止)和 error(守护已停下，没有隧道)关了也不影响任何东西，不打扰用户。
func needsCloseConfirm(st proxy.State) bool {
	switch st {
	case proxy.StateProvisioning, proxy.StateConnecting, proxy.StateOnline, proxy.StateReconnecting:
		return true
	}
	return false
}

// closeDialogOptions：Windows 的 QuestionDialog 是系统 是/否 框(自定义按钮无效，返回 "Yes"/"No")；
// macOS 必须显式给按钮，否则拿不到用户选了什么。两边默认按钮都是"不退出"。
func closeDialogOptions(goos string) wruntime.MessageDialogOptions {
	o := wruntime.MessageDialogOptions{
		Type:          wruntime.QuestionDialog,
		Title:         closeTitle,
		Message:       closeMessage,
		DefaultButton: "No",
	}
	if goos == "darwin" {
		o.Buttons = []string{closeQuitBtn, closeKeepBtn}
		o.DefaultButton = closeKeepBtn
		o.CancelButton = closeKeepBtn
	}
	return o
}

// keepOpen 只有用户明确选了「不退出」才拦下关闭。其它任何结果(包括弹框失败：Wails v2.5.0 在 Windows 上
// 吞掉 MessageBox 的错误、返回 "" 且 err=nil)都照用户点关闭的意思退出，不能让窗口关不掉(审查 W2)。
func keepOpen(res string) bool { return res == "No" || res == closeKeepBtn }

// ---- 推送 ----

func (a *App) signal() {
	select {
	case a.kick <- struct{}{}:
	default: // 已有一个待推送的信号，推的时候会读最新状态
	}
}

func (a *App) emitLoop(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-a.kick:
		}
		a.mu.Lock()
		emit, closed := a.emit, a.closed
		a.mu.Unlock()
		if closed {
			return
		}
		if emit != nil {
			func() {
				defer func() { _ = recover() }() // 推送失败(窗口正在销毁等)不影响隧道
				emit(a.GetStatus())
			}()
		}
	}
}

// updateLoop 启动 updateFirst 后查一次，之后成功每 updateEvery(加抖动)、失败每 updateRetry 再查。
// 查失败不清掉上次的结论 (网络抖一下不能让「有新版」的提示消失)，也不打扰用户，只记进诊断信息。
func (a *App) updateLoop(stop <-chan struct{}) {
	wait := a.updateFirst
	for {
		t := time.NewTimer(wait)
		select {
		case <-stop:
			t.Stop()
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		go func() {
			select {
			case <-stop:
			case <-ctx.Done():
			}
			cancel()
		}()
		info, ok, err := a.checkUpdate(ctx)
		cancel()
		a.mu.Lock()
		a.updateChecked = time.Now()
		if err != nil {
			a.updateErr = clipRunes(err.Error(), 120)
			wait = a.updateRetry
		} else {
			a.updateErr = ""
			a.update = nil
			if ok {
				a.update = &info
			}
			wait = a.updateEvery
			if a.updateEvery >= 10 {
				wait += time.Duration(mrand.Int63n(int64(a.updateEvery / 10)))
			}
		}
		a.mu.Unlock()
		a.signal()
	}
}

func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func (a *App) addNote(s string) {
	a.mu.Lock()
	a.notes = append(a.notes, time.Now().Format("01-02 15:04:05")+" "+s)
	a.mu.Unlock()
}

// ---- 前端调用的方法 ----

type StartResult struct {
	OK    bool   `json:"ok"`
	Code  string `json:"code"`
	Error string `json:"error"`
}

// Status 是给前端的状态。前 4 个字段与旧版含义一致(running / configured / reason / code)，其余为新增。
type Status struct {
	Running    bool   `json:"running"` // 恒等于 state=="online"
	Configured bool   `json:"configured"`
	Reason     string `json:"reason"` // 未配置的原因
	Code       string `json:"code"`   // 登录代码；掉线重连期间保持不变(端口和口令是固定的)

	State         string `json:"state"` // idle / provisioning / connecting / online / reconnecting / error
	Title         string `json:"title"`
	Hint          string `json:"hint"` // 可能多行
	HintLevel     string `json:"hintLevel"`
	Since         int64  `json:"since"` // 以下时间均为 unix 毫秒，0 = 无
	LastOnlineAt  int64  `json:"lastOnlineAt"`
	NextRetryAt   int64  `json:"nextRetryAt"`
	Attempt       int    `json:"attempt"`
	Disconnects   int    `json:"disconnects"`
	ErrKind       string `json:"errKind"` // config / license / conflict / auth / network / ""
	ClientIDShort string `json:"clientIdShort"`
	Version       string `json:"version"`

	CodeChanged bool   `json:"codeChanged"` // 本次运行中代码变过(换了端口)，需要重新粘贴
	Sticky      bool   `json:"sticky"`      // 后端给的是按本机固定的线路(老后端为 false)
	Warning     string `json:"warning"`     // 本机 ID 没能保存等长期提示

	Update *UpdateStatus `json:"update,omitempty"` // 有新版时才有 (点过「稍后」的非必须更新本次运行不再带)
}

// UpdateStatus 是界面顶部的新版本提示。下载地址不给前端：点按钮时由后端校验后交给系统浏览器打开。
type UpdateStatus struct {
	Latest   string `json:"latest"`
	Notes    string `json:"notes"`
	Site     string `json:"site"`     // 下载站点域名: 浏览器没打开时提示用户手动访问
	Required bool   `json:"required"` // 当前版本低于服务端要求的最低版本
}

// StartProxy 启动隧道守护，立即返回(不再阻塞到隧道建好)，之后的进展通过 proxy:status 事件推送。
// error 状态下调用即「重试」。只有没配置后端地址时返回 ok:false。
func (a *App) StartProxy() StartResult {
	if ok, why := a.cfg.Valid(); !ok {
		return StartResult{Error: why}
	}
	a.session.Start()
	return StartResult{OK: true, Code: a.session.Code()}
}

// StopProxy 停止隧道(最多约 3s)，返回停止后的状态。
func (a *App) StopProxy() Status {
	a.session.Stop()
	return a.GetStatus()
}

// GetStatus 返回当前状态(前端每 3s 轮询一次作为事件推送的兜底)。
func (a *App) GetStatus() Status {
	return a.statusFrom(a.session.Snapshot())
}

func (a *App) statusFrom(st proxy.Status) Status {
	ok, why := a.cfg.Valid()
	dto := Status{
		Running:       st.Running,
		Configured:    ok,
		Reason:        why,
		Code:          st.Code,
		State:         string(st.State),
		Title:         st.Title,
		Hint:          st.Hint,
		HintLevel:     st.HintLevel,
		Since:         unixMilli(st.Since),
		LastOnlineAt:  unixMilli(st.LastOnlineAt),
		NextRetryAt:   unixMilli(st.NextRetryAt),
		Attempt:       st.Attempt,
		Disconnects:   st.Disconnects,
		ErrKind:       string(st.ErrKind),
		ClientIDShort: a.ident.Short(),
		Version:       version,
		CodeChanged:   st.CodeChanged,
		Sticky:        st.LeaseSticky,
		Warning:       a.ident.Warning,
	}
	a.mu.Lock()
	if u := a.update; u != nil && (u.Required || u.Latest != a.updateDismissed) {
		dto.Update = &UpdateStatus{Latest: u.Latest, Notes: u.Notes, Site: u.Site, Required: u.Required}
	}
	a.mu.Unlock()
	if !ok && st.State == proxy.StateIdle {
		// 没配置时守护根本不会启动：直接按"需要用户处理"展示。
		dto.State = string(proxy.StateError)
		dto.ErrKind = string(proxy.ErrKindConfig)
		dto.Title = "未配置"
		dto.Hint = "客户端未配置后端地址(apiURL)，请联系提供方。"
		dto.HintLevel = proxy.HintError
	}
	return dto
}

func unixMilli(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// OpenUpdate 用系统浏览器打开新版下载地址 (下载后用户自己退出旧版、打开新版；本机 ID 不变，端口和代码不变)。
// 没有可用更新 / 地址不合法时返回 false。
func (a *App) OpenUpdate() bool {
	a.mu.Lock()
	u, open := a.update, a.openURL
	a.mu.Unlock()
	if u == nil || open == nil || proxy.ValidateUpdateURL(u.URL) != nil {
		return false
	}
	open(u.URL)
	return true
}

// DismissUpdate「稍后」：本次运行不再提示这个版本 (更新的版本出来会再提示；必须更新的不能忽略)。
func (a *App) DismissUpdate() Status {
	a.mu.Lock()
	if a.update != nil && !a.update.Required {
		a.updateDismissed = a.update.Latest
	}
	a.mu.Unlock()
	a.signal()
	return a.GetStatus()
}

// updateSummary 给诊断信息用的一行。
func (a *App) updateSummary() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.cfg.UpdateURL == "":
		return "未配置更新地址"
	case a.updateChecked.IsZero():
		return "尚未检查"
	case a.updateErr != "" && a.update == nil:
		return "检查失败(" + a.updateErr + ")"
	case a.update != nil && a.update.Required:
		return "有新版 " + a.update.Latest + " (低于最低版本, 必须更新)"
	case a.update != nil:
		return "有新版 " + a.update.Latest
	}
	return "已是最新 (检查于 " + a.updateChecked.Format("01-02 15:04") + ")"
}

// CopyCode 用系统剪贴板复制当前代码(比网页里的 navigator.clipboard 可靠：不需要用户手势)。
func (a *App) CopyCode() bool {
	code := a.session.Code()
	a.mu.Lock()
	clip := a.clipboard
	a.mu.Unlock()
	if code == "" || clip == nil {
		return false
	}
	return clip(code) == nil
}

// GetDiagnostics 返回给技术支持看的诊断信息(已打码：不含 token / socks5 口令 / 代码 / 完整本机 ID)。
func (a *App) GetDiagnostics() string {
	st := a.session.Snapshot()
	a.mu.Lock()
	notes := append([]string(nil), a.notes...)
	a.mu.Unlock()

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	ts := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.Format("2006-01-02 15:04:05 -0700")
	}

	line("wxbot 本地代理 诊断信息")
	line("生成时间: %s", ts(time.Now()))
	line("版本: %s (%s/%s, %s) %s", version, goruntime.GOOS, goruntime.GOARCH, goruntime.Version(), orDash(buildStamp))
	line("后端: %s", orDash(a.cfg.APIURL))
	line("更新: %s", a.updateSummary())
	persist := "已保存"
	if !a.ident.Persisted {
		persist = "临时(未能保存)"
	}
	line("本机 ID: %s…(%s)", a.ident.Short(), persist)
	line("主机标识(client): %s", proxy.LegacyClientID())
	line("状态: %s / %s (errKind=%s)", st.State, st.Title, orDash(string(st.ErrKind)))
	if st.RemotePort > 0 {
		line("线路: %s:%d (固定线路=%v)", st.ServerAddr, st.RemotePort, st.LeaseSticky)
	} else {
		line("线路: -")
	}
	if st.Code != "" {
		line("代码: 已下发(%d 字符，本次运行中变过=%v)", len(st.Code), st.CodeChanged)
	} else {
		line("代码: -")
	}
	line("进入当前状态: %s", ts(st.Since))
	line("最近在线: %s", ts(st.LastOnlineAt))
	line("下次重试: %s", ts(st.NextRetryAt))
	line("连续重试: %d  本次运行掉线: %d", st.Attempt, st.Disconnects)
	line("最近错误: %s", orDash(st.LastError))
	for _, n := range notes {
		line("说明: %s", n)
	}

	line("")
	line("--- 状态变化(最近 %d 次) ---", 50)
	for _, t := range a.session.History() {
		line("%s  %s → %s  %s  %s", t.At.Format("01-02 15:04:05"), t.From, t.To, orDash(string(t.ErrKind)), t.Title)
	}

	logs := a.session.Logs()
	if len(logs) > diagLogLines {
		logs = logs[len(logs)-diagLogLines:]
	}
	line("")
	line("--- 日志(最近 %d 行) ---", len(logs))
	for _, l := range logs {
		line("%s", l)
	}

	out := a.session.Redact(b.String())
	if id := a.ident.ID; id != "" {
		out = strings.ReplaceAll(out, id, a.ident.Short()+"…")
	}
	return redactHomeDir(out)
}

// redactHomeDir 诊断信息里的用户目录(Windows 上含用户名)替换成 ~ (审查 W6)。
func redactHomeDir(s string) string {
	home, err := os.UserHomeDir()
	if err != nil || len(home) < 4 {
		return s
	}
	s = strings.ReplaceAll(s, home, "~")
	if alt := filepath.ToSlash(home); alt != home {
		s = strings.ReplaceAll(s, alt, "~")
	}
	return s
}

const diagLogLines = 100

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
