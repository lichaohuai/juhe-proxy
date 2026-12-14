package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCoder 模拟密封盒: 每次 Encode 产出不同串 (随机 nonce); sealID 模拟封装公钥。
type testCoder struct{ sealID string }

func (c testCoder) Fingerprint(port int, user, pass string) string {
	return Fingerprint("h", port, user, pass, c.sealID)
}

func (c testCoder) Encode(port int, user, pass string) string {
	r, _ := randHex(8)
	return fmt.Sprintf("WXP1:%d:%s:%s:%s", port, user, pass, r)
}

type env struct {
	path  string
	start int
	end   int
	mu    sync.Mutex
	busy  map[int]bool
	now   time.Time
	coder Coder
}

func newEnv(t *testing.T, start, end int) *env {
	t.Helper()
	return &env{path: filepath.Join(t.TempDir(), "leases.json"), start: start, end: end,
		busy: map[int]bool{}, now: time.Unix(1_800_000_000, 0), coder: testCoder{"pub"}}
}

func (e *env) setBusy(p int, v bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if v {
		e.busy[p] = true
	} else {
		delete(e.busy, p)
	}
}

func (e *env) advance(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *env) options() Options {
	return Options{Path: e.path, PortStart: e.start, PortEnd: e.end, Reserved: map[int]bool{16327: true},
		Coder: e.coder,
		Busy: func() map[int]bool {
			e.mu.Lock()
			defer e.mu.Unlock()
			m := make(map[int]bool, len(e.busy))
			for k, v := range e.busy {
				m[k] = v
			}
			return m
		},
		Now: func() time.Time {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.now
		}}
}

func (e *env) open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(e.options())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func id(i int) string { return fmt.Sprintf("%032x", i+1) }

func sameLease(a, b Lease) bool {
	return a.Port == b.Port && a.User == b.User && a.Pass == b.Pass && a.Token == b.Token && a.Code == b.Code
}

func TestStableAcrossRestart(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	s := e.open(t)
	r1, err := s.Acquire(id(1), "425fd6813423")
	if err != nil || !r1.New {
		t.Fatal(err, r1.New)
	}
	if !hex32Re.MatchString(r1.Lease.Token) {
		t.Fatalf("token not 32 hex (len %d)", len(r1.Lease.Token))
	}
	if tok, ok := s.TokenForPort(r1.Lease.Port); !ok || tok != r1.Lease.Token {
		t.Fatal("token index missing new lease")
	}
	s2 := e.open(t) // 进程重启
	r2, err := s2.Acquire(id(1), "425fd6813423")
	if err != nil || r2.New {
		t.Fatal(err, r2.New)
	}
	if !sameLease(r1.Lease, r2.Lease) {
		t.Fatal("lease changed across restart")
	}
	if tok, ok := s2.TokenForPort(r1.Lease.Port); !ok || tok != r1.Lease.Token {
		t.Fatal("token index not rebuilt on open")
	}
	if r2.Lease.Issues != 2 {
		t.Fatalf("issues=%d", r2.Lease.Issues)
	}
	for _, p := range []string{e.path, e.path + ".bak"} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm %v", filepath.Base(p), st.Mode().Perm())
		}
	}
	if _, err := s.Acquire("425fd6813423", ""); err == nil {
		t.Fatal("non-normalized installId must be refused")
	}
}

func TestFreshStoreWritesEmptyFile(t *testing.T) {
	e := newEnv(t, 16000, 16010)
	e.open(t)
	ff, err := readFile(e.path)
	if err != nil || len(ff.Leases) != 0 {
		t.Fatalf("fresh open must write an empty v1 file: %v", err)
	}
	// 目录不可写 → 打不开 (不带着「永远存不住」的库启动)
	e2 := newEnv(t, 16000, 16010)
	e2.path = filepath.Join(t.TempDir(), "no-such-dir", "leases.json")
	if _, err := Open(e2.options()); err == nil {
		t.Fatal("unwritable dir must fail Open")
	}
}

func TestUniqueReservedBusyAndConcurrency(t *testing.T) {
	e := newEnv(t, 16300, 16399) // 100 端口, 1 保留(16327) + 2 忙 = 97 可用
	e.setBusy(16330, true)
	e.setBusy(16331, true)
	s := e.open(t)

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for i := 0; i < 4; i++ { // 插件路径并发读快照
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
					for p := 16300; p <= 16399; p++ {
						_, _ = s.TokenForPort(p)
					}
				}
			}
		}()
	}

	var wg sync.WaitGroup
	res := make([]Result, 97)
	for i := 0; i < 97; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			r, err := s.Acquire(id(i), "")
			if err != nil {
				t.Error(err)
			}
			res[i] = r
		}(i)
		go func(i int) { defer wg.Done(); _, _ = s.Acquire(id(i), "") }(i) // 同 id 并发双击
	}
	wg.Wait()
	close(stop)
	readers.Wait()

	seen := map[int]bool{}
	tokens := map[string]bool{}
	for i, r := range res {
		if r.Lease.Port == 16327 || r.Lease.Port == 16330 || r.Lease.Port == 16331 || seen[r.Lease.Port] {
			t.Fatalf("bad port %d for %d", r.Lease.Port, i)
		}
		seen[r.Lease.Port] = true
		if tokens[r.Lease.Token] {
			t.Fatal("duplicate token")
		}
		tokens[r.Lease.Token] = true
		again, _ := s.Acquire(id(i), "")
		if !sameLease(again.Lease, r.Lease) {
			t.Fatalf("id %d not stable", i)
		}
		if tok, ok := s.TokenForPort(r.Lease.Port); !ok || tok != r.Lease.Token {
			t.Fatalf("token index wrong for id %d", i)
		}
	}
	if _, err := s.Acquire(id(500), ""); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("want exhausted, got %v", err)
	}
	if _, err := s.PickEphemeral(); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("ephemeral must not steal leased ports: %v", err)
	}
	// 30 天后: 最久未活跃且不在监听的租约可被挤掉; 在监听的(在线)绝不挤
	e.advance(31 * 24 * time.Hour)
	victim := res[5].Lease
	for i := range res {
		if i != 5 {
			e.setBusy(res[i].Lease.Port, true) // 其余全在线
		}
	}
	r, err := s.Acquire(id(500), "")
	if err != nil || r.Lease.Port != victim.Port {
		t.Fatalf("evict: %v, got port %d want %d", err, r.Lease.Port, victim.Port)
	}
	if tok, _ := s.TokenForPort(victim.Port); tok != r.Lease.Token || tok == victim.Token {
		t.Fatal("evicted port must carry the new lease's token")
	}
	// 被挤掉的老主人回来: 拿到的是一条全新租约 (池子仍满且其余都在线 → 满)
	if _, err := s.Acquire(id(5), ""); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("evicted owner: %v", err)
	}
}

func TestBusyOwnPortIsHintNotReassign(t *testing.T) {
	e := newEnv(t, 16000, 16010)
	s := e.open(t)
	r1, _ := s.Acquire(id(1), "")
	e.setBusy(r1.Lease.Port, true) // 上次的僵尸隧道还挂在 frps 上
	r2, _ := s.Acquire(id(1), "")
	if !sameLease(r2.Lease, r1.Lease) || !r2.PortBusy || r2.New {
		t.Fatalf("must keep port and flag busy: busy=%v new=%v", r2.PortBusy, r2.New)
	}
	// 持续被占 → 显式 Rotate 才换端口; user/pass/令牌 一并换新 (SEC-3: 旧 code 的口令只能在旧端口上用), code 变
	r3, err := s.Rotate(id(1))
	if err != nil || r3.Lease.Port == r1.Lease.Port || !r3.New || !r3.Rotated {
		t.Fatalf("rotate: %v", err)
	}
	if r3.Lease.User == r1.Lease.User || r3.Lease.Pass == r1.Lease.Pass || r3.Lease.Token == r1.Lease.Token {
		t.Fatal("rotate must issue fresh user/pass/token: the stale code still carries the old ones to the old, unprotected port")
	}
	if !hex32Re.MatchString(r3.Lease.Token) || !strings.HasPrefix(r3.Lease.User, "u_") || len(r3.Lease.Pass) != 32 {
		t.Fatal("rotated credentials malformed")
	}
	if r3.Lease.Code == r1.Lease.Code || r3.Lease.Rotations != 1 {
		t.Fatal("rotate must re-encode the code")
	}
	if _, ok := s.TokenForPort(r1.Lease.Port); ok {
		t.Fatal("old port must no longer be protected after rotate")
	}
	if tok, ok := s.TokenForPort(r3.Lease.Port); !ok || tok != r3.Lease.Token {
		t.Fatal("new port must be protected by the new token after rotate")
	}
	// 新端口没被占 → 拒绝
	if _, err := s.Rotate(id(1)); !errors.Is(err, ErrPortNotBusy) {
		t.Fatalf("rotate on non-busy port must be refused: %v", err)
	}
	if _, err := s.Rotate(id(2)); !errors.Is(err, ErrNoLease) {
		t.Fatalf("rotate without lease: %v", err)
	}
	// 重启后仍是换过的端口
	r4, _ := e.open(t).Acquire(id(1), "")
	if !sameLease(r4.Lease, r3.Lease) {
		t.Fatal("rotated lease not persisted")
	}
}

func TestCorruptFallsBackToBakNeverEmpty(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	s := e.open(t)
	r1, _ := s.Acquire(id(1), "")
	_, _ = s.Acquire(id(2), "") // 第二次写 → .bak = 只含 id1 的上一版
	if err := os.WriteFile(e.path, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := e.open(t)
	r, _ := s2.Acquire(id(1), "")
	if !sameLease(r.Lease, r1.Lease) {
		t.Fatal("bak recovery lost lease")
	}
	if m, _ := filepath.Glob(e.path + ".corrupt-*"); len(m) != 1 {
		t.Fatalf("corrupt main file must be kept aside, got %v", m)
	}
	// 从 .bak 恢复后又写了一次: .bak 不能被坏文件覆盖 → 再坏一次主文件仍能恢复
	if err := os.WriteFile(e.path, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Second) // .corrupt-<ts> 换个名字
	r, _ = e.open(t).Acquire(id(1), "")
	if !sameLease(r.Lease, r1.Lease) {
		t.Fatal("second bak recovery lost lease")
	}

	// 版本号不认识 = 损坏
	if err := os.WriteFile(e.path, []byte(`{"version":2,"leases":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.path+".bak", []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.options()); err == nil {
		t.Fatal("unknown version + corrupt bak must refuse to start")
	}
	// 主文件、.bak 都坏 → 拒绝启动
	if err := os.WriteFile(e.path, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.options()); err == nil {
		t.Fatal("both corrupt must refuse to start")
	}
	// 空对象 "{}" 不是合法的 v1 文件 (防止被当成空库)
	if err := os.WriteFile(e.path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.options()); err == nil {
		t.Fatal(`"{}" + corrupt bak must refuse to start`)
	}
}

func TestMainMissingUsesBak(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	s := e.open(t)
	r1, _ := s.Acquire(id(1), "")
	_, _ = s.Acquire(id(1), "")
	if err := s.Flush(); err != nil { // 命中只改记账 (内存), Flush 再写一版 → .bak 里有 id1
		t.Fatal(err)
	}
	if err := os.Remove(e.path); err != nil {
		t.Fatal(err)
	}
	r, _ := e.open(t).Acquire(id(1), "")
	if !sameLease(r.Lease, r1.Lease) {
		t.Fatal("missing main must restore from .bak, not start empty")
	}
	if err := os.Remove(e.path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.path+".bak", []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(e.options()); err == nil {
		t.Fatal("missing main + corrupt bak must refuse to start")
	}
}

func TestPersistFailureRollsBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 无视目录权限")
	}
	e := newEnv(t, 16000, 16010)
	s := e.open(t)
	r1, _ := s.Acquire(id(1), "")
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)

	if _, err := s.Acquire(id(2), ""); err == nil {
		t.Fatal("persist failure must fail the acquire")
	}
	if a, _ := s.Count(); a != 1 {
		t.Fatalf("failed acquire must roll back, active=%d", a)
	}
	for p := 16000; p <= 16010; p++ {
		if tok, ok := s.TokenForPort(p); ok && p != r1.Lease.Port {
			t.Fatalf("unsaved lease leaked into plugin index (port %d, token len %d)", p, len(tok))
		}
	}
	before := r1.Lease
	// 老租约 code 不变: 记账写不进去也照常下发 (租约本身早已落盘)
	if r, err := s.Acquire(id(1), ""); err != nil || !sameLease(r.Lease, before) {
		t.Fatalf("re-issue of a persisted lease must not fail on a bookkeeping write: %v", err)
	}
	e.setBusy(r1.Lease.Port, true)
	if _, err := s.Rotate(id(1)); err == nil {
		t.Fatal("persist failure must fail rotate")
	}
	if tok, ok := s.TokenForPort(before.Port); !ok || tok != before.Token {
		t.Fatal("failed rotate must keep the old port protected")
	}
	os.Chmod(dir, 0o700)
	r, err := s.Acquire(id(1), "")
	if err != nil || !sameLease(r.Lease, before) || r.Lease.Issues != 3 {
		t.Fatalf("state after rollback: %v issues=%d", err, r.Lease.Issues)
	}
	if _, _, err := s.Sweep(); err != nil { // 记账只在内存: 下一次 sweep 合并落盘
		t.Fatal(err)
	}
	if r, _ := e.open(t).Acquire(id(1), ""); r.Lease.Issues != 4 {
		t.Fatalf("in-memory bookkeeping must be written by the next successful persist, issues=%d", r.Lease.Issues)
	}
}

func TestRecodeNotSavedIsRolledBack(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 无视目录权限")
	}
	e := newEnv(t, 16000, 16010)
	r1, _ := e.open(t).Acquire(id(1), "")
	e.coder = testCoder{"new-pub"} // 换了封装公钥 → 需要重新封
	s := e.open(t)
	dir := filepath.Dir(e.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if _, err := s.Acquire(id(1), ""); err == nil {
		t.Fatal("a re-sealed code that could not be saved must not be handed out")
	}
	os.Chmod(dir, 0o700)
	r2, err := s.Acquire(id(1), "")
	if err != nil || r2.Lease.Code == r1.Lease.Code || r2.Lease.Port != r1.Lease.Port {
		t.Fatalf("re-seal after recovery: %v", err)
	}
	if r3, _ := e.open(t).Acquire(id(1), ""); r3.Lease.Code != r2.Lease.Code {
		t.Fatal("re-sealed code must be the persisted one")
	}
}

func TestSweep(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	s := e.open(t)
	a, _ := s.Acquire(id(1), "")
	b, _ := s.Acquire(id(2), "")
	e.setBusy(a.Lease.Port, true)
	e.advance(181 * 24 * time.Hour)
	touched, removed, err := s.Sweep()
	if err != nil || touched != 1 || removed != 1 {
		t.Fatalf("sweep %d %d %v", touched, removed, err)
	}
	if _, ok := s.TokenForPort(b.Lease.Port); ok {
		t.Fatal("swept lease must leave the plugin index")
	}
	if r, _ := s.Acquire(id(1), ""); !sameLease(r.Lease, a.Lease) {
		t.Fatal("online long-running client lost lease")
	}
	// 立刻再扫: 没变化不落盘
	if touched, removed, err := s.Sweep(); err != nil || touched != 0 || removed != 0 {
		t.Fatalf("idle sweep %d %d %v", touched, removed, err)
	}
	// 重启后被删的不回来
	if a2, _ := e.open(t).Count(); a2 != 1 {
		t.Fatalf("active after restart %d", a2)
	}
}

func TestEphemeralHolds(t *testing.T) {
	e := newEnv(t, 16000, 16002) // 3 端口
	s := e.open(t)
	p1, err1 := s.PickEphemeral()
	p2, err2 := s.PickEphemeral()
	if err1 != nil || err2 != nil || p1 == p2 {
		t.Fatalf("ephemeral: %d %d %v %v", p1, p2, err1, err2)
	}
	// 新租约要避开刚发给老客户端的端口 (它们的 frpc 还没来得及注册)
	r, err := s.Acquire(id(1), "")
	if err != nil || r.Lease.Port == p1 || r.Lease.Port == p2 {
		t.Fatalf("lease took a held port: %d (%d,%d) %v", r.Lease.Port, p1, p2, err)
	}
	// 只剩 hold 中的端口时照样发 (hold 只是尽量避开), 但绝不发租约端口
	p3, err := s.PickEphemeral()
	if err != nil || p3 == r.Lease.Port {
		t.Fatalf("fallback to held port: %d %v", p3, err)
	}
	e.advance(3 * time.Minute)
	if _, _, err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	n := len(s.holds)
	s.mu.Unlock()
	if n != 0 {
		t.Fatalf("expired holds not pruned: %d", n)
	}
}

func TestParkedPreservedAcrossPoolChange(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	s := e.open(t)
	var r Result
	for i := 0; ; i++ { // 找一条落在 16100 以上的租约
		r, _ = s.Acquire(id(i), "")
		if r.Lease.Port > 16100 {
			break
		}
	}
	e.end = 16100 // 配置手滑把池子缩了
	s2 := e.open(t)
	if _, ok := s2.TokenForPort(r.Lease.Port); ok {
		t.Fatal("parked lease must not be active")
	}
	if _, p := s2.Count(); p != 1 {
		t.Fatalf("parked=%d", p)
	}
	_, _ = s2.Acquire(id(9999), "") // 期间照常写盘
	ff, err := readFile(e.path)
	if err != nil || ff.Leases[r.Lease.InstallID] == nil {
		t.Fatal("parked lease must survive writes")
	}
	e.end = 16999 // 配置改回来
	s3 := e.open(t)
	if tok, ok := s3.TokenForPort(r.Lease.Port); !ok || tok != r.Lease.Token {
		t.Fatal("parked lease must come back when the pool is restored")
	}
	r2, _ := s3.Acquire(r.Lease.InstallID, "")
	if !sameLease(r2.Lease, r.Lease) {
		t.Fatal("restored lease differs")
	}
}

func TestLoadFixups(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	now := e.now.Unix()
	ff := fileFormat{Version: 1, Leases: map[string]*Lease{
		id(1): {InstallID: id(1), Port: 16010, User: "u_a", Pass: "p", LastActiveAt: now - 100}, // 无令牌 → 补发
		id(2): {InstallID: id(2), Port: 16010, User: "u_b", Pass: "p", Token: strings.Repeat("a", 32), LastActiveAt: now},
		id(3): {InstallID: id(3), Port: 16327, User: "u_c", Pass: "p", Token: strings.Repeat("b", 32)},
		"bad": {InstallID: "bad", Port: 16011},
	}}
	b, _ := json.Marshal(ff)
	if err := os.WriteFile(e.path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s := e.open(t)
	if a, p := s.Count(); a != 1 || p != 2 {
		t.Fatalf("active=%d parked=%d", a, p)
	}
	if tok, _ := s.TokenForPort(16010); tok != strings.Repeat("a", 32) {
		t.Fatal("duplicate port must keep the most recently active lease")
	}
	if _, ok := s.TokenForPort(16327); ok {
		t.Fatal("reserved port must never be protected as a lease")
	}
	got, err := readFile(e.path) // 补发的令牌已落盘
	if err != nil || !hex32Re.MatchString(got.Leases[id(1)].Token) || got.Leases["bad"] != nil {
		t.Fatalf("fixups not persisted: %v", err)
	}
	// id(1) 被暂存了 (端口冲突), 再来要就分新端口
	r, err := s.Acquire(id(1), "")
	if err != nil || !r.New || r.Lease.Port == 16010 {
		t.Fatalf("parked id re-acquire: %v new=%v port=%d", err, r.New, r.Lease.Port)
	}
	if _, p := s.Count(); p != 1 {
		t.Fatal("re-acquired id must leave the parked set")
	}
}

func TestSealChangeReencodesOnlyWhenNeeded(t *testing.T) {
	e := newEnv(t, 16000, 16999)
	r1, _ := e.open(t).Acquire(id(1), "")
	e.coder = testCoder{"other-pub"} // 换了封装公钥
	r2, _ := e.open(t).Acquire(id(1), "")
	if r2.Lease.Code == r1.Lease.Code {
		t.Fatal("seal key change must re-encode")
	}
	if r2.Lease.Port != r1.Lease.Port || r2.Lease.User != r1.Lease.User || r2.Lease.Pass != r1.Lease.Pass || r2.Lease.Token != r1.Lease.Token {
		t.Fatal("seal key change must not touch the payload")
	}
	r3, _ := e.open(t).Acquire(id(1), "")
	if r3.Lease.Code != r2.Lease.Code {
		t.Fatal("code must be byte-identical once re-encoded")
	}
}

func TestIDs(t *testing.T) {
	for in, want := range map[string]string{
		"425fd6813423": "", "": "", "unknown": "", "0000000000000000": "",
		"3F2504E0-4F89-11D3-9A0C-0305E82C3301":   "3f2504e04f8911d39a0c0305e82c3301",
		" 3f2504e04f8911d39a0c0305e82c3301 ":     "3f2504e04f8911d39a0c0305e82c3301",
		"3f2504e04f8911d39a0c0305e82c3301zz":     "",
		"3f2504e0-4f89-11d3-9a0c-0305e82c330g":   "",
		"3f2504e04f8911d39a0c0305e82c3301\n":     "3f2504e04f8911d39a0c0305e82c3301",
		"3f2504e04f8911d39a0c0305e82c33011":      "",
		"--3f2504e04f8911d39a0c0305e82c3301----": "3f2504e04f8911d39a0c0305e82c3301",
	} {
		if got := NormalizeInstallID(in); got != want {
			t.Fatalf("%q → %q want %q", in, got, want)
		}
	}
	if ShortID("3f2504e04f8911d39a0c0305e82c3301") != "3f2504e0" || ShortID("abc") != "abc" {
		t.Fatal("ShortID")
	}
}

func TestProcParse(t *testing.T) {
	d := t.TempDir()
	// 3F85 = 16261 LISTEN(0A); 3FC7 = 16327 LISTEN; 1F90 ESTABLISHED(01) 不算
	v6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000000000000:3F85 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n" +
		"   1: 00000000000000000000000000000000:3FC7 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n" +
		"   2: 00000000000000000000000000000000:1F90 0100007F000000000000000000000000:D431 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n"
	v4 := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1F99 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n"
	os.WriteFile(filepath.Join(d, "tcp6"), []byte(v6), 0o644)
	os.WriteFile(filepath.Join(d, "tcp"), []byte(v4), 0o644)
	got := ListeningPorts(filepath.Join(d, "tcp"), filepath.Join(d, "tcp6"), filepath.Join(d, "missing"))
	if !got[16261] || !got[16327] || !got[8089] || got[8080] || len(got) != 3 {
		t.Fatalf("%v", got)
	}
}
