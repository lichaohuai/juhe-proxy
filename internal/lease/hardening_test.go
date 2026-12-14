package lease

// 审查发现的回归锁 (COMPAT-1 / SEC-1 / F2 / SEC-3 / SEC-4 / SEC-5 / SEC-6 / F1 / SEC-7)。

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// COMPAT-1 / SEC-1 / F2: 谁都能编 installId 刷租约; 刷满之后老客户端 (PickEphemeral) 也不能拿不到端口,
// 从没上过线的刷池租约过了 PendingTTL 要能被真客户挤掉, 而在线过的租约不会被当成「刷池」挤掉。
func TestLeaseFloodLeavesLegacyReserve(t *testing.T) {
	e := newEnv(t, 16000, 16019) // 20 个端口
	opt := e.options()
	opt.LegacyReserve = 3
	s, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	var got []Result
	for i := 0; ; i++ {
		r, err := s.Acquire(id(i), "")
		if err != nil {
			if !errors.Is(err, ErrPoolExhausted) {
				t.Fatal(err)
			}
			break
		}
		got = append(got, r)
		if i > 40 {
			t.Fatal("pool never filled")
		}
	}
	if len(got) != 17 {
		t.Fatalf("flood must stop at pool-reserve = 17 leases, got %d", len(got))
	}
	seen := map[int]bool{}
	for i := 0; i < 3; i++ { // 老客户端照样领得到端口 (以前: ErrPoolExhausted → HTTP 503)
		p, err := s.PickEphemeral()
		if err != nil {
			t.Fatalf("legacy client starved by a lease flood: %v", err)
		}
		if _, leased := s.TokenForPort(p); leased || seen[p] {
			t.Fatalf("legacy got leased/duplicate port %d", p)
		}
		seen[p] = true
	}

	// 真客户上线过的租约: sweep 看到端口在监听 → OnlineAt; 只留 got[4] 从没上过线
	for i, r := range got {
		if i != 4 {
			e.setBusy(r.Lease.Port, true)
		}
	}
	if _, _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		e.setBusy(r.Lease.Port, false) // 全部离线 (但都没超过 SoftTTL)
	}
	// PendingTTL 内: 刚建的租约不挤 (真客户可能正在建隧道)
	if _, err := s.Acquire(id(100), ""); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("a fresh pending lease must not be evicted yet: %v", err)
	}
	e.advance(2 * time.Hour)
	r, err := s.Acquire(id(100), "")
	if err != nil || r.Lease.Port != got[4].Lease.Port {
		t.Fatalf("new client must evict the never-online lease (port %d): got %d %v", got[4].Lease.Port, r.Lease.Port, err)
	}
	if _, err := s.Acquire(id(101), ""); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("leases that have been online are protected until SoftTTL: %v", err)
	}
	if _, err := s.PickEphemeral(); err != nil {
		t.Fatalf("legacy reserve must survive evictions too: %v", err)
	}
	// 重启后 OnlineAt 还在 (落盘了)
	s2, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Acquire(id(102), ""); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("OnlineAt must survive a restart: %v", err)
	}
}

// SEC-5: 老租约命中 / 老客户端领端口 不重写整个 leases.json (以前每次都 MarshalIndent+fsync+rename 整个文件,
// 刷同一个 installId 就能占住全局锁); 记账由 sweep 合并落盘。
func TestHitPathDoesNotRewriteFile(t *testing.T) {
	e := newEnv(t, 16000, 16099)
	s := e.open(t)
	if _, err := s.Acquire(id(1), ""); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(e.path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if _, err := s.Acquire(id(1), "425fd6813423"); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		if _, err := s.PickEphemeral(); err != nil {
			t.Fatal(err)
		}
	}
	after, err := os.Stat(e.path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("hits / legacy picks must not rewrite leases.json")
	}
	if _, _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	ff, err := readFile(e.path)
	if err != nil {
		t.Fatal(err)
	}
	l := ff.Leases[id(1)]
	if l == nil || l.Issues != 201 || l.HostHash != "425fd6813423" || ff.Legacy == nil || len(ff.Legacy.Ports) != 5 {
		t.Fatalf("sweep must flush the in-memory bookkeeping: %+v", l)
	}
	// 没有新变化: sweep 不再写
	st1, _ := os.Stat(e.path)
	if _, _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(e.path); !os.SameFile(st1, st2) {
		t.Fatal("idle sweep must not rewrite the file")
	}
}

// SEC-4: 有人拿着共享 token 在所有空闲池端口上注册几秒 → 全部被记成「见过在监听」。隔离只是偏好:
// 新客户照样拿得到端口 (不 503), 而且先用监听历史最短的 (一闪而过的抢注), 长期在用的老客户端端口排最后。
func TestQuarantinePoisoningIsOnlyAPreference(t *testing.T) {
	e := newEnv(t, 16000, 16009)
	s := e.open(t)
	const veteran = 16005 // 真老客户端: 连着在线好几个小时, 然后休眠
	e.setBusy(veteran, true)
	for h := 0; h < 4; h++ {
		if _, _, err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
		e.advance(61 * time.Minute)
	}
	e.setBusy(veteran, false)
	for p := 16000; p <= 16009; p++ { // 抢注者一闪而过 (连老客户端空出来的端口一起占)
		e.setBusy(p, true)
	}
	if _, err := s.PickEphemeral(); !errors.Is(err, ErrPoolExhausted) { // 任何一次发码都会顺带观察
		t.Fatalf("all ports busy: %v", err)
	}
	for p := 16000; p <= 16009; p++ {
		e.setBusy(p, false)
	}
	e.advance(10 * time.Minute)
	if _, lis := s.Quarantined(); lis != 10 {
		t.Fatalf("setup: want all 10 ports seen listening, got %d", lis)
	}
	for i := 0; i < 9; i++ {
		r, err := s.Acquire(id(i), "")
		if err != nil {
			t.Fatalf("new client #%d got %v after a few seconds of squatting (was: 503 for the whole quarantine)", i, err)
		}
		if r.Lease.Port == veteran {
			t.Fatalf("the long-established legacy port %d must be the very last choice (lease #%d)", veteran, i)
		}
	}
	if r, err := s.Acquire(id(9), ""); err != nil || r.Lease.Port != veteran {
		t.Fatalf("last: %d %v", r.Lease.Port, err)
	}
}

// SEC-6: 连刷老接口让所有空闲端口都处于 2 分钟 hold 中, 新客户不能因此 503 (hold 只是礼让);
// 而且 hold 中 (刚发出、从没见过在监听) 的端口排在「见过在监听」的老客户端端口前面。
func TestHeldPortsAreOnlyACourtesy(t *testing.T) {
	e := newEnv(t, 16000, 16004)
	s := e.open(t)
	held := map[int]bool{}
	for i := 0; i < 5; i++ {
		p, err := s.PickEphemeral()
		if err != nil {
			t.Fatal(err)
		}
		held[p] = true
	}
	r, err := s.Acquire(id(1), "")
	if err != nil || !held[r.Lease.Port] {
		t.Fatalf("new client blocked by legacy holds: %d %v", r.Lease.Port, err)
	}

	e2 := newEnv(t, 16000, 16002)
	s2 := e2.open(t)
	e2.setBusy(16000, true) // 老客户端在线过
	if _, _, err := s2.Sweep(); err != nil {
		t.Fatal(err)
	}
	e2.setBusy(16000, false)
	for i := 0; i < 2; i++ { // 另两个端口刚发给老客户端 (hold 中)
		if p, err := s2.PickEphemeral(); err != nil || p == 16000 {
			t.Fatalf("legacy pick %d %v", p, err)
		}
	}
	for i := 0; i < 2; i++ {
		if r, err := s2.Acquire(id(10+i), ""); err != nil || r.Lease.Port == 16000 {
			t.Fatalf("held ports must be used before a port seen listening: %d %v", r.Lease.Port, err)
		}
	}
}

// F1 (failure): 启动时只有「老客户端端口痕迹」需要写、而磁盘写不进去 → 不能拒绝启动
// (provisiond 起不来 = frps 插件不通 = 所有新注册被拒); 租约本身完整载入, 痕迹由 sweep 补写。
func TestOpenToleratesHistoryOnlyWriteFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 无视目录权限")
	}
	e := newEnv(t, 16000, 16009)
	s := e.open(t)
	r1, _ := s.Acquire(id(1), "")
	// 老客户端端口必须避开 id1 随机拿到的租约端口, 否则它算"已租"不进 legacy 历史 (曾 1/10 偶发失败)。
	legacy := 16007
	if r1.Lease.Port == legacy {
		legacy = 16008
	}
	e.setBusy(legacy, true) // 一个老客户端在线
	if _, _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Hour) // 痕迹旧了 1h 以上: 重启时的观察会要求落盘
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil { // 模拟磁盘满 / 只读挂载
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	s2, err := Open(e.options())
	if err != nil {
		t.Fatalf("history-only write failure must not stop provisiond: %v", err)
	}
	if r, err := s2.Acquire(id(1), ""); err != nil || !sameLease(r.Lease, r1.Lease) {
		t.Fatalf("leases must be served from memory: %v", err)
	}
	if p, err := s2.PickEphemeral(); err != nil || p == legacy {
		t.Fatalf("legacy: %d %v", p, err)
	}
	os.Chmod(dir, 0o700)
	if _, _, err := s2.Sweep(); err != nil {
		t.Fatal(err)
	}
	ff, err := readFile(e.path)
	if err != nil || ff.Legacy.Ports[legacy] == nil || ff.Legacy.Ports[legacy].Listening != e.now.Unix() {
		t.Fatalf("sweep must write the pending history: %v", err)
	}
	// 首次运行(目录不可写)仍然拒绝启动: 那时没有任何东西可丢, 早发现早处理
	e2 := newEnv(t, 16000, 16009)
	d2 := filepath.Dir(e2.path)
	os.Chmod(d2, 0o500)
	defer os.Chmod(d2, 0o700)
	if _, err := Open(e2.options()); err == nil {
		t.Fatal("first run in an unwritable directory must still fail")
	}
}

// SEC-7 / F3: provisiond -check 用只读方式打开: 主文件坏了也不挪走、不写任何文件。
func TestReadOnlyOpenTouchesNothing(t *testing.T) {
	e := newEnv(t, 16000, 16009)
	s := e.open(t)
	_, _ = s.Acquire(id(1), "")
	_, _ = s.Acquire(id(2), "") // .bak = 只含 id1 的上一版
	if err := os.WriteFile(e.path, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	opt := e.options()
	opt.ReadOnly = true
	opt.Busy = nil
	ro, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := ro.Count(); a != 1 {
		t.Fatalf("read-only open must load the .bak: %d", a)
	}
	if m, _ := filepath.Glob(e.path + ".corrupt-*"); len(m) != 0 {
		t.Fatalf("read-only open must not move files: %v", m)
	}
	if b, _ := os.ReadFile(e.path); !bytes.Equal(b, []byte("{garbage")) {
		t.Fatal("read-only open must not rewrite the main file")
	}
	if _, err := ro.Acquire(id(3), ""); err == nil {
		t.Fatal("read-only store must refuse to allocate")
	}
	// 两个都坏: 只读检查照样报错 (= 真启动也会拒绝)
	os.WriteFile(e.path+".bak", []byte("{garbage"), 0o600)
	if _, err := Open(opt); err == nil {
		t.Fatal("read-only open of a broken store must fail")
	}
}
