package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- backoff ----

func TestBackoffSchedule(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 30, 60, 60, 60}
	for i, w := range want {
		got := backoffDelay(i+1, nil, 0, nil)
		if got != w*time.Second {
			t.Errorf("attempt %d: got %v want %v", i+1, got, w*time.Second)
		}
	}
	if got := backoffDelay(0, nil, 0, nil); got != time.Second {
		t.Errorf("attempt<1 应按第 1 次算: %v", got)
	}
	// ±20% 抖动的两端
	if got := backoffDelay(7, nil, 0.2, func() float64 { return 0 }); got != 48*time.Second {
		t.Errorf("下界应为 -20%%: %v", got)
	}
	if got := backoffDelay(7, nil, 0.2, func() float64 { return 0.999999 }); got < 71*time.Second || got > 72*time.Second {
		t.Errorf("上界应接近 +20%%: %v", got)
	}
	for i := 0; i < 200; i++ {
		d := backoffDelay(3, nil, backoffJitter, nil)
		if d < 3200*time.Millisecond || d > 4800*time.Millisecond {
			t.Fatalf("第 3 次抖动越界: %v", d)
		}
	}
}

// ---- socks5 probe ----

// fakeSocks 是一个最小的 SOCKS5 服务端：按 method 回协商，按账号密码回认证，并记录认证后是否还收到了数据。
type fakeSocks struct {
	ln        net.Listener
	method    byte // 协商回复的方法
	user      string
	pass      string
	silent    bool // 什么都不回(模拟隧道后半段断了)
	conns     atomic.Int32
	mu        sync.Mutex
	extraRecv int
}

func startFakeSocks(t *testing.T, fs *fakeSocks) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fs.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fs.conns.Add(1)
			go fs.serve(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (fs *fakeSocks) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if fs.silent {
		io.Copy(io.Discard, c)
		return
	}
	var g [3]byte
	if _, err := io.ReadFull(c, g[:]); err != nil {
		return
	}
	c.Write([]byte{0x05, fs.method})
	if fs.method != 0x02 {
		return
	}
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	u := make([]byte, h[1])
	io.ReadFull(c, u)
	var pl [1]byte
	io.ReadFull(c, pl[:])
	p := make([]byte, pl[0])
	io.ReadFull(c, p)
	if string(u) == fs.user && string(p) == fs.pass {
		c.Write([]byte{0x01, 0x00})
	} else {
		c.Write([]byte{0x01, 0x01})
		return
	}
	// 认证通过后探测方应直接断开，不发 CONNECT。
	buf := make([]byte, 64)
	n, _ := c.Read(buf)
	fs.mu.Lock()
	fs.extraRecv += n
	fs.mu.Unlock()
}

func TestProbeSocks5(t *testing.T) {
	ctx := context.Background()
	good := &fakeSocks{method: 0x02, user: "u_a", pass: "p_secret"}
	port := startFakeSocks(t, good)
	if err := probeSocks5(ctx, "127.0.0.1", port, "u_a", "p_secret", 2*time.Second); err != nil {
		t.Fatalf("正确账号应探测成功: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	good.mu.Lock()
	extra := good.extraRecv
	good.mu.Unlock()
	if extra != 0 {
		t.Fatalf("认证后不应再发任何数据(CONNECT)，实际多发了 %d 字节", extra)
	}

	err := probeSocks5(ctx, "127.0.0.1", port, "u_a", "wrong", 2*time.Second)
	if probeStageOf(err) != probeStageAuth {
		t.Fatalf("错误口令应在 auth 阶段失败: %v", err)
	}

	noAuth := &fakeSocks{method: 0x00}
	if err := probeSocks5(ctx, "127.0.0.1", startFakeSocks(t, noAuth), "u", "p", 2*time.Second); probeStageOf(err) != probeStageAuth {
		t.Fatalf("不要求认证的端口(不是我们的隧道)应判失败: %v", err)
	}

	silent := &fakeSocks{silent: true}
	start := time.Now()
	err = probeSocks5(ctx, "127.0.0.1", startFakeSocks(t, silent), "u", "p", 500*time.Millisecond)
	if probeStageOf(err) != probeStageGreeting || time.Since(start) > 2*time.Second {
		t.Fatalf("不回应时应在超时内以 greeting 阶段失败: %v (%v)", err, time.Since(start))
	}

	closed := freeLocalPort(t)
	if err := probeSocks5(ctx, "127.0.0.1", closed, "u", "p", time.Second); probeStageOf(err) != probeStageDial {
		t.Fatalf("没人监听应在 dial 阶段失败: %v", err)
	}

	// ctx 取消要能立刻打断一个卡住的探测。
	cctx, cancel := context.WithCancel(ctx)
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start = time.Now()
	if err := probeSocks5(cctx, "127.0.0.1", startFakeSocks(t, &fakeSocks{silent: true}), "u", "p", 10*time.Second); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("取消应立即结束探测: %v (%v)", err, time.Since(start))
	}
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

// ---- migrateCleanup ----

func touch(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// 从旧的 TestCleanupLegacyFrpcOnlyTouchesOwnDir 移植：老版本释放的 frpc.exe 只在我们独占的
// wxbot-proxy 目录里清理；程序自身目录里同名文件可能是用户按提示自己放的，绝不能删。
func TestCleanupLegacyFrpcOnlyTouchesOwnDir(t *testing.T) {
	root := t.TempDir()
	own := filepath.Join(root, StateDirName)
	legacy := filepath.Join(own, "frpc.exe")
	touch(t, legacy)

	appDir := filepath.Join(root, "Program Files", "wxbot")
	userOwn := filepath.Join(appDir, "frpc.exe")
	touch(t, userOwn)

	migrateCleanup(appDir, []string{own, appDir}, "")
	if exists(legacy) {
		t.Error("自有目录里的老版本残留应被清理")
	}
	if !exists(userOwn) {
		t.Error("程序目录里用户自备的 frpc.exe 不能删")
	}
}

func TestMigrateCleanup(t *testing.T) {
	root := t.TempDir()
	exeDir := filepath.Join(root, "Downloads")
	local := filepath.Join(root, "Local", StateDirName, "bin")
	roaming := filepath.Join(root, "Roaming", StateDirName, "bin")
	tmp := filepath.Join(root, "Temp")
	tmpOwn := filepath.Join(tmp, StateDirName)
	stateDir := filepath.Join(root, "Local", StateDirName)

	gone := []string{
		filepath.Join(exeDir, "wxbot-frpc.exe"),
		filepath.Join(exeDir, "wxbot-frpc-2.exe"),
		filepath.Join(exeDir, "wxbot-frpc.exe.123456.part"),
		filepath.Join(local, "wxbot-frpc.exe"),
		filepath.Join(local, "wxbot-frpc.exe.99.part"),
		filepath.Join(local, "frpc.exe"),
		filepath.Join(roaming, "wxbot-frpc-2.exe"),
		filepath.Join(roaming, "frpc"),
		filepath.Join(tmpOwn, "wxbot-frpc.exe"),
		filepath.Join(tmpOwn, "junk.part"),
		filepath.Join(tmp, "wxbot-frpc-1234.toml"), // 含 token / 口令
		filepath.Join(tmp, "wxbot-frpc-abcd.toml"),
	}
	kept := []string{
		filepath.Join(exeDir, "frpc.exe"),               // 用户自备
		filepath.Join(exeDir, "frpc"),                   // 用户自备
		filepath.Join(exeDir, "movie.mkv.part"),         // 浏览器正在下载的文件
		filepath.Join(exeDir, "wxbot本地代理.exe"),          // 程序本身
		filepath.Join(tmp, "other-app.toml"),            // 别人的临时文件
		filepath.Join(stateDir, clientFileName),         // 新版状态文件
		filepath.Join(stateDir, instanceLockName),       // 新版锁文件
		filepath.Join(root, "Other", "bin", "frpc.exe"), // 不是 wxbot-proxy 目录
	}
	for _, p := range append(append([]string{}, gone...), kept...) {
		touch(t, p)
	}

	removed := migrateCleanup(exeDir, []string{local, roaming, tmpOwn, filepath.Join(root, "Other", "bin")}, tmp)
	for _, p := range gone {
		if exists(p) {
			t.Errorf("应删除: %s", p)
		}
	}
	for _, p := range kept {
		if !exists(p) {
			t.Errorf("不应删除: %s", p)
		}
	}
	if len(removed) != len(gone) {
		t.Errorf("返回的删除列表应有 %d 项，实际 %d: %v", len(gone), len(removed), removed)
	}
	if exists(local) || exists(roaming) || exists(tmpOwn) {
		t.Error("清空后的旧释放目录应顺手删掉")
	}
	if !exists(stateDir) {
		t.Error("状态目录本身不能删")
	}
	// 再跑一次什么都不做，不报错。
	if again := migrateCleanup(exeDir, []string{local, roaming, tmpOwn}, tmp); len(again) != 0 {
		t.Errorf("第二次不应再删东西: %v", again)
	}
}

// ---- 单实例锁 ----

func TestInstanceLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), StateDirName)
	a, err := AcquireInstanceLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireInstanceLock(dir); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("第二个实例应拿不到锁: %v", err)
	}
	if b, _ := os.ReadFile(a.Path()); strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		t.Errorf("锁文件应写入 pid，实际 %q", b)
	}
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	b, err := AcquireInstanceLock(dir)
	if err != nil {
		t.Fatalf("释放后应能重新拿到锁: %v", err)
	}
	b.Release()
	if err := (*InstanceLock)(nil).Release(); err != nil {
		t.Error("nil Release 应无害")
	}
}

// ---- redact / ring ----

func TestRedactAndRing(t *testing.T) {
	s := redactSecrets("token=abcdef123 pass=pw_secret_1 ok", []string{"abcdef123", "pw_secret_1", "", "ab"})
	if strings.Contains(s, "abcdef123") || strings.Contains(s, "pw_secret_1") || !strings.Contains(s, "ok") {
		t.Fatalf("打码不对: %q", s)
	}
	r := newLogRing(3)
	for _, l := range []string{"1", "2", "3", "4", "5"} {
		r.add(l)
	}
	if got := strings.Join(r.lines(), ","); got != "3,4,5" {
		t.Fatalf("环形缓冲应保留最后 3 条: %s", got)
	}
}
