package lease

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 老客户端端口隔离: 见过在监听 / 作为临时端口发出过的非租约端口, 隔离期内不分配成新租约端口。
func TestQuarantineKeepsLegacyPortsOutOfNewLeases(t *testing.T) {
	e := newEnv(t, 16000, 16009) // 10 个端口
	e.setBusy(16003, true)       // 启动时就有个老客户端在线
	s := e.open(t)
	if tot, lis := s.Quarantined(); tot != 1 || lis != 1 {
		t.Fatalf("startup observation: total=%d listening=%d", tot, lis)
	}
	e.setBusy(16003, false) // 它睡着了 (frpc 醒来会拿 16003 重新注册)

	p1, err := s.PickEphemeral()
	if err != nil || p1 == 16003 {
		t.Fatalf("ephemeral must prefer ports without legacy traces: %d %v", p1, err)
	}
	e.advance(2 * time.Hour) // 让 p1 / p2 的发出时间可区分, 且 hold 过期
	p2, err := s.PickEphemeral()
	if err != nil || p2 == 16003 || p2 == p1 {
		t.Fatalf("second ephemeral: %d %v", p2, err)
	}
	e.advance(3 * time.Minute)

	quarantined := map[int]bool{16003: true, p1: true, p2: true}
	for i := 0; i < 7; i++ { // 10 - 3 = 7 个干净端口
		r, err := s.Acquire(id(i), "")
		if err != nil || quarantined[r.Lease.Port] {
			t.Fatalf("lease %d got quarantined port %d (%v)", i, r.Lease.Port, err)
		}
	}
	// 干净端口用完: 新租约的退路 = 只发出过、没见过监听的端口, 发出最早的先用; 见过监听的 16003 排在最后
	r, err := s.Acquire(id(7), "")
	if err != nil || r.Lease.Port != p1 {
		t.Fatalf("last resort must take the oldest issued-only port %d, got %d (%v)", p1, r.Lease.Port, err)
	}
	r, err = s.Acquire(id(8), "")
	if err != nil || r.Lease.Port != p2 {
		t.Fatalf("last resort #2: want %d got %d (%v)", p2, r.Lease.Port, err)
	}
	// 老客户端的临时端口照样可以发 16003 (非粘性, 不会被插件拦)
	if p, err := s.PickEphemeral(); err != nil || p != 16003 {
		t.Fatalf("legacy may still reuse legacy ports: %d %v", p, err)
	}
	e.advance(3 * time.Minute)        // hold 过期
	if err := s.Flush(); err != nil { // 老客户端端口痕迹由 sweep/Flush 合并落盘
		t.Fatal(err)
	}

	// 记录落盘在 leases.json (0600, 有 .bak), 重启后仍生效
	for _, p := range []string{e.path, e.path + ".bak"} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm: %v", filepath.Base(p), err)
		}
	}
	ff, err := readFile(e.path)
	if err != nil || ff.Legacy == nil || ff.Legacy.Ports[16003] == nil || ff.Legacy.Ports[16003].Listening == 0 || ff.Legacy.Since == 0 {
		t.Fatalf("legacy history not persisted: %v", err)
	}
	s2 := e.open(t)
	if _, lis := s2.Quarantined(); lis != 1 {
		t.Fatalf("quarantine must survive a restart: listening=%d", lis)
	}
	// 默认隔离期 30 天: 8 天后 (超过旧的 7 天默认) 仍在隔离 (COMPAT-3: 长假休眠的老客户端)
	e.advance(8 * 24 * time.Hour)
	if _, _, err := s2.Sweep(); err != nil {
		t.Fatal(err)
	}
	if _, lis := s2.Quarantined(); lis != 1 {
		t.Fatalf("a legacy port seen 8 days ago must still be quarantined by default: listening=%d", lis)
	}

	// 隔离期满 (+1h 余量) 后 sweep 清掉痕迹
	e.advance(22*24*time.Hour + 2*time.Hour)
	if _, _, err := s2.Sweep(); err != nil {
		t.Fatal(err)
	}
	if tot, _ := s2.Quarantined(); tot != 0 {
		t.Fatalf("expired traces not pruned: %d", tot)
	}
	ff, _ = readFile(e.path)
	if ff.Legacy != nil && ff.Legacy.Ports[16003] != nil {
		t.Fatal("pruned trace must be removed from the file")
	}
	r, err = s2.Acquire(id(9), "")
	if err != nil || r.Lease.Port != 16003 {
		t.Fatalf("after the quarantine the port is free again: %d %v", r.Lease.Port, err)
	}
}

func TestQuarantineSweepObservesAndRotateAvoids(t *testing.T) {
	e := newEnv(t, 16000, 16004)
	s := e.open(t)
	r, _ := s.Acquire(id(1), "")
	e.setBusy(r.Lease.Port, true) // 租约端口在监听 = 主人在线: 不算老客户端痕迹
	var legacyPort int
	for p := 16000; p <= 16004; p++ {
		if p != r.Lease.Port {
			legacyPort = p
			break
		}
	}
	e.setBusy(legacyPort, true)
	if _, _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_, leasedTracked := s.legacy[r.Lease.Port]
	lvl := s.quarantineLevelLocked(legacyPort, e.now.Unix())
	s.mu.Unlock()
	if leasedTracked || lvl != 2 {
		t.Fatalf("sweep: leased tracked=%v legacy level=%d", leasedTracked, lvl)
	}
	ff, err := readFile(e.path)
	if err != nil || ff.Legacy == nil || ff.Legacy.Ports[legacyPort] == nil {
		t.Fatal("sweep observation must be persisted")
	}
	e.setBusy(legacyPort, false)
	// 主人的端口一直被占 → 反复 Rotate: 只要还有别的端口, 新端口就不是见过在监听的老客户端端口。
	// 5 个端口: 1 个老客户端痕迹, 其余每轮被占一个 → 3 轮后只剩隔离端口 → 最后手段才用它 (不 503)。
	for i := 0; i < 3; i++ {
		rr, err := s.Rotate(id(1))
		if err != nil {
			t.Fatalf("rotate %d: %v", i, err)
		}
		if rr.Lease.Port == legacyPort {
			t.Fatal("rotate moved a lease onto a quarantined legacy port")
		}
		e.setBusy(rr.Lease.Port, true)
	}
	if rr, err := s.Rotate(id(1)); err != nil || rr.Lease.Port != legacyPort {
		t.Fatalf("rotate may use a port seen listening only as the very last resort: %d %v", rr.Lease.Port, err)
	}
	if _, err := s.Rotate(id(1)); err == nil {
		t.Fatal("nothing left: rotate must fail")
	}
}

func TestQuarantineSeedOnlyWithinFirstPeriod(t *testing.T) {
	e := newEnv(t, 16000, 16001)
	opt := e.options()
	opt.QuarantineSeed = []int{16001, 17000, 16327} // 池外 / 保留端口被忽略
	s, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := s.Acquire(id(1), ""); err != nil || r.Lease.Port != 16000 {
		t.Fatalf("seeded port must be avoided: %d %v", r.Lease.Port, err)
	}
	if tot, lis := s.Quarantined(); tot != 1 || lis != 1 {
		t.Fatalf("seeded port counts as seen listening: total=%d listening=%d", tot, lis)
	}
	// 隔离期过后重启, 种子还在配置里: 按「开始记录的时间」打戳, 不会被重新延长
	e.advance(DefaultQuarantineTTL + 2*time.Hour)
	s2, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	if tot, _ := s2.Quarantined(); tot != 0 {
		t.Fatalf("seed must not extend the quarantine on restart: total=%d", tot)
	}
	if r, err := s2.Acquire(id(2), ""); err != nil || r.Lease.Port != 16001 {
		t.Fatalf("seed must not extend the quarantine on restart: %d %v", r.Lease.Port, err)
	}
}

func TestQuarantineDisabled(t *testing.T) {
	e := newEnv(t, 16000, 16001)
	opt := e.options()
	opt.QuarantineTTL = -1
	e.setBusy(16001, true)
	s, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	e.setBusy(16001, false)
	p, _ := s.PickEphemeral()
	a, err1 := s.Acquire(id(1), "")
	b, err2 := s.Acquire(id(2), "") // 关闭时 hold 中的端口也能给租约 (原行为)
	if err1 != nil || err2 != nil || a.Lease.Port == b.Lease.Port {
		t.Fatalf("disabled quarantine: %v %v", err1, err2)
	}
	_ = p
	ff, _ := readFile(e.path)
	if ff.Legacy != nil {
		t.Fatal("disabled quarantine must not record anything")
	}
}

func TestEphemeralStillIssuedWhenHistoryWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 无视目录权限")
	}
	e := newEnv(t, 16000, 16009)
	s := e.open(t)
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	p, err := s.PickEphemeral()
	if err != nil || p == 0 {
		t.Fatalf("legacy client must still get a port when the disk write fails: %v", err)
	}
	os.Chmod(dir, 0o700)
	if _, _, err := s.Sweep(); err != nil { // 下一次 sweep 把内存里的记录补写
		t.Fatal(err)
	}
	ff, err := readFile(e.path)
	if err != nil || ff.Legacy == nil || ff.Legacy.Ports[p] == nil || ff.Legacy.Ports[p].Issued == 0 {
		t.Fatalf("pending trace not written by the next persist: %v", err)
	}
}
