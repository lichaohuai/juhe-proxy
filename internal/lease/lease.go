// Package lease —— provisiond 的【粘性租约】: 同一台客户端(installId) 永远拿到同一个
// remotePort + socks5 user/pass + leaseToken + 同一串 code (字节级相同, 跨客户端/服务端重启)。
//
// 为什么要粘: wxbot 把 code 持久化在设备上(devices.proxy_code), 重启复活时重新解码去连。
// 以前每次打开客户端都换端口换凭据, wxbot 里存的 code 就指向死端口 → 只能让客户重贴。
//
// 存储 = 配置旁的 JSON 文件(0600), 原子写 (tmp+fsync+rename+fsync dir, 旧版本滚成 .bak),
// 单把互斥锁串行化「读-改-落盘」; 落盘失败就回滚内存, 绝不发出没存住的租约/code
// (老租约只是记账没写进去时照常下发, 见 Acquire)。
// frps NewProxy 插件走 TokenForPort: 读一份原子发布的 端口→令牌 快照, 不加锁、不碰磁盘。
//
// 老客户端隔离 (QuarantineTTL, 默认 30 天): 非租约端口一旦被看到在监听、或作为临时端口发给老客户端,
// 隔离期内尽量不分配成新的粘性租约端口 —— 老客户端睡醒/断网/frps 重启后会拿原端口重新注册,
// 不能让它撞上别人的租约。痕迹与租约写在同一个文件里 (legacyPorts 字段)。
//
// 防刷池 (谁都能编一个 installId 来领租约):
//   - LegacyReserve: 新租约永远给老客户端留够这么多个可用端口 —— 租约再多也挤不死老客户端;
//   - 从没上过线的租约 (OnlineAt=0) 过了 PendingTTL 就可以被新租约挤掉, 不享受 SoftTTL 保护;
//   - 隔离、hold 都只是「偏好」: 实在没有干净端口时, 新租约按代价从小到大退而求其次, 不会因此 503。
//
// 落盘节流: 只有「新租约 / 换端口 / 重新封码 / 挤掉 / 删除」立即落盘; 老租约命中的记账、老客户端端口痕迹
// 只改内存, 由每分钟的 Sweep (或退出前 Flush) 合并落盘 —— 刷接口不会变成刷磁盘。
package lease

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const fileVersion = 1

var hex32Re = regexp.MustCompile(`^[0-9a-f]{32}$`) // installId / leaseToken: 128-bit 随机, 小写 hex

// NormalizeInstallID 接受 32hex 或带横线的 UUID(大小写均可), 统一成 32 位小写 hex;
// 其它(含老客户端的 12hex 主机名哈希、""、"unknown")返回 "" = 不粘性。
func NormalizeInstallID(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	if hex32Re.MatchString(s) {
		return s
	}
	return ""
}

// ShortID 日志里只打 installId 前 8 位 (installId 相当于这台客户端的口令)。
func ShortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// Lease 一条粘性租约。Pass/Token/Code 都是机密: 只下发给租约主人, 绝不打日志。
type Lease struct {
	InstallID    string `json:"installId"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	Pass         string `json:"pass"`
	Token        string `json:"token"`   // leaseToken: 客户端放进 frp proxy metas["lease"], frps 插件据此校验端口归属
	Code         string `json:"code"`    // 上次发出的 code 原串, payload 不变就原样复用
	CodeFor      string `json:"codeFor"` // Coder.Fingerprint(port,user,pass) — 变了才重新封
	HostHash     string `json:"hostHash,omitempty"`
	CreatedAt    int64  `json:"createdAt"`
	LastIssuedAt int64  `json:"lastIssuedAt"`
	LastActiveAt int64  `json:"lastActiveAt"` // 发码 或 sweeper 看到端口在监听
	// OnlineAt 第一次看到这条租约的端口在监听 (= 客户端真的把隧道建起来了) 的时间; 0 = 从没上过线。
	// 从没上过线且建了超过 PendingTTL 的租约可被新租约挤掉 (防有人编 installId 刷满端口池)。
	OnlineAt  int64 `json:"onlineAt,omitempty"`
	Issues    int   `json:"issues"`
	Rotations int   `json:"rotations,omitempty"`
}

type fileFormat struct {
	Version int               `json:"version"`
	Leases  map[string]*Lease `json:"leases"`
	// Legacy 老客户端端口的使用痕迹 (隔离期判定用, 见 Store.legacy)。可选字段: 没有它的老文件照常加载。
	Legacy *legacyFile `json:"legacyPorts,omitempty"`
}

// PortSeen 一个【非租约】池端口最近一次被老客户端用过的痕迹 (unix 秒, 精度 1h)。
type PortSeen struct {
	Listening int64 `json:"listening,omitempty"` // 最近一次看到它在监听 (且当时不属于任何生效租约)
	Issued    int64 `json:"issued,omitempty"`    // 最近一次作为临时端口发给老客户端
	// First 这条记录里第一次看到它在监听的时间 (0 = 老文件/种子端口, 视为「历史很长」)。
	// Listening-First 越长, 越像是真有老客户端长期在用; 实在要动见过在监听的端口时先动历史最短的。
	First int64 `json:"first,omitempty"`
}

type legacyFile struct {
	Since int64             `json:"since"` // 开始记录的时间; 种子端口按它打戳 (见 Options.QuarantineSeed)
	Ports map[int]*PortSeen `json:"ports"`
}

// stampGranularity 痕迹时间戳只在变旧超过 1h 时才刷新 (= 才需要落盘), 隔离判定相应多留 1h 余量。
const stampGranularity = 3600

// observeBurstAlert 一次观察里新冒出来这么多个「非租约却在监听」的池端口 → 打告警 (多半有人拿着共享 token 抢注)。
const observeBurstAlert = 50

// Coder 负责生成 code。Fingerprint 必须是确定性的 (同 payload + 同封装密钥 → 同值);
// Encode 可以带随机数 (密封盒每次都不同), 所以 Store 只在 Fingerprint 变化时才重新 Encode。
type Coder interface {
	Fingerprint(port int, user, pass string) string
	Encode(port int, user, pass string) string
}

type Options struct {
	Path      string
	PortStart int
	PortEnd   int
	Reserved  map[int]bool  // 例如同一主机上已被占用的端口
	SoftTTL   time.Duration // 超过才允许在池满时被挤掉 (默认 30d)
	HardTTL   time.Duration // sweeper 直接删 (默认 180d)
	HoldTTL   time.Duration // 刚发给老客户端的临时端口在此期间尽量不再分出去 (默认 2min)
	// QuarantineTTL 老客户端端口隔离期 (默认 30d; <0 关闭): 这段时间内被看到在监听(且不属于租约) 或
	// 作为临时端口发出过的池端口, 尽量不分配成【新的】粘性租约端口 (新租约 / Rotate)。
	// 原因: 老客户端(外置 frpc) 睡眠/断网/frps 重启后会拿【原来的端口】重新注册; 若这个端口期间成了
	// 别人的租约, 插件(enforce)会拒它, 而老 app 只看 frpc 第一行状态 → 隧道静默死掉直到用户重开软件。
	// 30 天覆盖长假(国庆 10/1-10/8)级别的笔记本休眠; 7 天太短。
	QuarantineTTL time.Duration
	// LegacyReserve 新租约 / Rotate 永远给老客户端留着的可用端口数 (0 = 不留)。「可用」= 池内、非保留、
	// 不在监听、不属于租约。租约再多 (哪怕有人编 installId 刷) 也不会让老客户端领不到端口。
	LegacyReserve int
	// PendingTTL 从没上过线 (OnlineAt=0) 的租约建了这么久之后, 池满时可以被新租约挤掉 (默认 1h)。
	PendingTTL time.Duration
	// ReadOnly 只读打开 (provisiond -check 用): 绝不写文件、不挪走损坏的主文件。只能读, 不能分配。
	ReadOnly bool
	// QuarantineSeed 已知的老客户端端口 (例: wxbot 里已存代码对应的端口)。按「开始记录的时间」打戳,
	// 所以只在启用记录后的头一个隔离期内生效, 反复重启也不会延长。
	QuarantineSeed []int
	Busy           func() map[int]bool // 当前 LISTEN 端口 (读 /proc/net/tcp{,6}); nil = 不检查
	Now            func() time.Time
	Coder          Coder
	Logf           func(format string, args ...any) // nil = 不打
}

type Store struct {
	mu     sync.Mutex
	opt    Options
	byID   map[string]*Lease
	byPort map[int]string
	// parked: 文件里有、但当前配置下不能生效的租约 (端口出了池 / 被列为保留 / 端口重复)。
	// 原样写回文件, 不参与分配也不受插件保护; 配置改回来重启即恢复。防止一次配置手滑永久抹掉租约。
	parked map[string]*Lease
	// holds: 刚发给老客户端的临时端口 → 到期时间(unix)。老客户端拿到端口到 frpc 真正注册之间有几秒空档,
	// 这期间别再把它发给别人 / 分给新租约, 否则老客户端会撞上插件拒绝。只在内存, 重启丢失无妨。
	holds map[int]int64
	// legacy: 非租约池端口的使用痕迹 (看到在监听 / 作为临时端口发出), 与租约一起落盘在同一个文件里
	// (同样的原子写 + 0600 + .bak)。qttl 秒内有痕迹的端口不分配成新租约端口, 见 Options.QuarantineTTL。
	legacy      map[int]*PortSeen
	legacySince int64
	qttl        int64 // 隔离期(秒); 0 = 关闭
	histDirty   bool  // legacy 有变化还没落盘 (落盘失败时留在内存, 下次成功落盘补写)
	// statsDirty 租约的记账字段 (LastIssuedAt/LastActiveAt/Issues/HostHash/OnlineAt) 改了还没落盘。
	// 这些只影响「挤谁 / 删谁」, 丢了最多差一分钟, 所以由 Sweep 合并落盘, 不在每次发码时重写整个文件。
	statsDirty bool
	// tokens: 端口→leaseToken 快照, 每次成功落盘后整份替换; 插件请求只读它 (无锁、无磁盘 I/O)。
	tokens atomic.Pointer[map[int]string]
}

var (
	ErrPoolExhausted = errors.New("端口池已满")
	ErrNoLease       = errors.New("该 installId 没有租约")
	ErrPortNotBusy   = errors.New("端口未被占用, 无需换端口")
)

// Open 加载(或新建)租约库。
//   - 文件不存在: 有可用 .bak 就用 .bak (主文件被误删), 否则空库并立即写出一个空文件(顺带验证目录可写);
//   - 主文件损坏: 用 .bak, 损坏的主文件改名 .corrupt-<ts> 留证, 且不会被滚进 .bak;
//   - 主文件 与 .bak 都坏: 返回错误, 调用方必须拒绝启动 —— ★绝不空库启动 (那会给所有客户换端口/凭据,
//     打断 wxbot 里存的全部 code)。
func Open(opt Options) (*Store, error) {
	if opt.Path == "" {
		return nil, errors.New("租约库路径为空")
	}
	if opt.Coder == nil {
		return nil, errors.New("缺少 Coder")
	}
	if opt.PortStart <= 0 || opt.PortEnd < opt.PortStart || opt.PortEnd > 65535 {
		return nil, fmt.Errorf("端口池非法: %d-%d", opt.PortStart, opt.PortEnd)
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.SoftTTL <= 0 {
		opt.SoftTTL = 30 * 24 * time.Hour
	}
	if opt.HardTTL <= 0 {
		opt.HardTTL = 180 * 24 * time.Hour
	}
	if opt.HoldTTL <= 0 {
		opt.HoldTTL = 2 * time.Minute
	}
	if opt.Logf == nil {
		opt.Logf = func(string, ...any) {}
	}
	if opt.QuarantineTTL == 0 {
		opt.QuarantineTTL = DefaultQuarantineTTL
	}
	if opt.PendingTTL <= 0 {
		opt.PendingTTL = time.Hour
	}
	if opt.LegacyReserve < 0 {
		opt.LegacyReserve = 0
	}
	s := &Store{opt: opt, byID: map[string]*Lease{}, byPort: map[int]string{},
		parked: map[string]*Lease{}, holds: map[int]int64{}, legacy: map[int]*PortSeen{}}
	if opt.QuarantineTTL > 0 {
		s.qttl = int64(opt.QuarantineTTL / time.Second)
	}

	ff, loadDirty, err := s.load()
	if err != nil {
		return nil, err
	}
	// must: 不落盘就不能继续 (首次运行 = 顺带验证目录可写; 补发了令牌 = 不存住的话下次启动令牌又变)。
	// should: 最好落盘, 失败了内存里的状态照样是对的 (从 .bak 恢复 / 老客户端端口痕迹) → 告警后继续,
	// 由下一次 Sweep 补写。★不能因为「痕迹没写进去」就拒绝启动: provisiond 起不来 = frps 插件不通 =
	// 所有新注册 (含老客户端重连) 都被拒。
	must := loadDirty && ff == nil
	should := loadDirty && ff != nil
	if ff != nil {
		if s.adopt(ff) {
			must = true
		}
	}
	if s.initLegacyLocked(ff) {
		should = true
	}
	s.publishLocked()
	if opt.ReadOnly || !(must || should) {
		return s, nil
	}
	if err := s.persistLocked(); err != nil {
		if must {
			return nil, fmt.Errorf("租约库 %s 写入失败: %w", opt.Path, err)
		}
		s.histDirty = true // 让 Sweep 重试
		s.opt.Logf("告警: 租约库 %s 启动时落盘失败(%v); 租约已完整载入内存, 先照常服务, 由 sweep 继续重试写入", opt.Path, err)
	}
	return s, nil
}

// DefaultQuarantineTTL 老客户端端口隔离期默认值 (见 Options.QuarantineTTL)。
const DefaultQuarantineTTL = 30 * 24 * time.Hour

// load 返回要载入的内容; dirty=true 表示载入后需要立刻落盘一次 (新建 / 从 .bak 恢复)。
func (s *Store) load() (ff *fileFormat, dirty bool, err error) {
	p := s.opt.Path
	ff, err = readFile(p)
	if err == nil {
		return ff, false, nil
	}
	bak, errBak := readFile(p + ".bak")
	if errors.Is(err, os.ErrNotExist) {
		if errBak == nil {
			s.opt.Logf("租约库: %s 不存在但 .bak 可用, 从 .bak 恢复 %d 条", p, len(bak.Leases))
			return bak, true, nil
		}
		if errors.Is(errBak, os.ErrNotExist) {
			return nil, true, nil // 首次运行: 空库 (立刻写一个空文件)
		}
		return nil, false, fmt.Errorf("租约库 %s 不存在且 .bak 损坏: %v", p, errBak)
	}
	if errBak != nil {
		return nil, false, fmt.Errorf("租约库 %s 损坏且 .bak 不可用: %v / %v", p, err, errBak)
	}
	if s.opt.ReadOnly {
		s.opt.Logf("租约库: %s 损坏(%v), 将从 .bak 恢复 %d 条 (只读检查, 未改动任何文件)", p, err, len(bak.Leases))
		return bak, true, nil
	}
	// 主文件坏、.bak 好: 坏文件挪走留证, 这样下一次落盘不会把坏文件滚进 .bak 覆盖掉唯一的好备份。
	corrupt := fmt.Sprintf("%s.corrupt-%d", p, s.opt.Now().Unix())
	if rerr := os.Rename(p, corrupt); rerr != nil {
		return nil, false, fmt.Errorf("租约库 %s 损坏, 挪走失败: %v", p, rerr)
	}
	s.opt.Logf("租约库: %s 损坏(%v), 已挪到 %s, 从 .bak 恢复 %d 条", p, err, filepath.Base(corrupt), len(bak.Leases))
	return bak, true, nil
}

func readFile(p string) (*fileFormat, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var ff fileFormat
	if err := json.Unmarshal(b, &ff); err != nil {
		return nil, err
	}
	if ff.Version != fileVersion {
		return nil, fmt.Errorf("版本号 %d 不认识", ff.Version)
	}
	if ff.Leases == nil {
		ff.Leases = map[string]*Lease{}
	}
	if ff.Legacy != nil {
		for p, e := range ff.Legacy.Ports {
			if p <= 0 || p > 65535 || e == nil {
				delete(ff.Legacy.Ports, p)
			}
		}
	}
	return &ff, nil
}

// adopt 把文件内容装进内存; 返回 true = 有修补 (补发了令牌) 需要落盘。
func (s *Store) adopt(ff *fileFormat) (dirty bool) {
	// 先按 LastActiveAt 从新到旧排, 端口重复时留最近活跃的那条 (结果与 map 遍历顺序无关)。
	ids := make([]string, 0, len(ff.Leases))
	for id, l := range ff.Leases {
		if l == nil || NormalizeInstallID(id) != id || l.InstallID != id || l.Port <= 0 {
			s.opt.Logf("租约库: 丢弃非法条目 %q", ShortID(id))
			continue
		}
		ids = append(ids, id)
	}
	sortByActiveDesc(ids, ff.Leases)
	for _, id := range ids {
		l := ff.Leases[id]
		if !hex32Re.MatchString(l.Token) {
			tok, err := randHex(16)
			if err == nil {
				l.Token = tok
				dirty = true
			}
		}
		_, dup := s.byPort[l.Port]
		switch {
		case l.Port < s.opt.PortStart || l.Port > s.opt.PortEnd:
			s.opt.Logf("租约库: id=%s 端口 %d 不在池 %d-%d 内, 暂存不生效", ShortID(id), l.Port, s.opt.PortStart, s.opt.PortEnd)
			s.parked[id] = l
		case s.opt.Reserved[l.Port]:
			s.opt.Logf("租约库: id=%s 端口 %d 已列为保留端口, 暂存不生效", ShortID(id), l.Port)
			s.parked[id] = l
		case dup:
			s.opt.Logf("租约库: id=%s 端口 %d 与更近活跃的租约重复, 暂存不生效", ShortID(id), l.Port)
			s.parked[id] = l
		default:
			s.byID[id] = l
			s.byPort[l.Port] = id
		}
	}
	return dirty
}

func sortByActiveDesc(ids []string, m map[string]*Lease) {
	// 条目最多一千来条, 插入排序足够, 免引 sort/slices 带来 go 版本差异。
	for i := 1; i < len(ids); i++ {
		for j := i; j > 0 && less(m[ids[j]], m[ids[j-1]]); j-- {
			ids[j], ids[j-1] = ids[j-1], ids[j]
		}
	}
}

func less(a, b *Lease) bool { // a 应排在 b 前面 = a 更近活跃 (同值按 id 定序)
	if a.LastActiveAt != b.LastActiveAt {
		return a.LastActiveAt > b.LastActiveAt
	}
	return a.InstallID < b.InstallID
}

// publishLocked 重建 端口→令牌 快照 (≤1000 条, O(n) 足够便宜)。只在内存状态确定(落盘成功/回滚后)时调用。
func (s *Store) publishLocked() {
	m := make(map[int]string, len(s.byPort))
	for port, id := range s.byPort {
		if l := s.byID[id]; l != nil && l.Token != "" {
			m[port] = l.Token
		}
	}
	s.tokens.Store(&m)
}

// initLegacyLocked 装入文件里的老客户端端口痕迹; 首次启用时记下开始时间, 打种子戳,
// 并立刻观察一次当前在监听的端口 (不必等第一次 sweep)。返回 true = 需要落盘。
func (s *Store) initLegacyLocked(ff *fileFormat) (dirty bool) {
	if ff != nil && ff.Legacy != nil {
		s.legacySince = ff.Legacy.Since
		for p, e := range ff.Legacy.Ports {
			s.legacy[p] = e
		}
	}
	if s.qttl <= 0 {
		return false // 关闭时原样保留文件里的记录, 不再新增
	}
	now := s.opt.Now().Unix()
	if s.legacySince <= 0 {
		s.legacySince = now
		dirty = true
	}
	for _, p := range s.opt.QuarantineSeed {
		if !s.trackableLocked(p) {
			continue
		}
		e := s.legacy[p]
		if e == nil {
			e = &PortSeen{}
			s.legacy[p] = e
		}
		if e.Listening < s.legacySince {
			e.Listening = s.legacySince
			dirty = true
		}
	}
	if s.observeLocked(s.busy(), now) {
		dirty = true
	}
	return dirty
}

// trackableLocked 池内、非保留、当前不属于生效租约的端口 (= 老客户端/临时端口的地盘)。
func (s *Store) trackableLocked(p int) bool {
	if p < s.opt.PortStart || p > s.opt.PortEnd || s.opt.Reserved[p] {
		return false
	}
	_, leased := s.byPort[p]
	return !leased
}

// observeLocked 记下此刻在监听的非租约池端口。只在时间戳旧了 1h 以上才刷新 (控制落盘频率)。
// 返回 true = 有新变化 (histDirty 已置位)。
func (s *Store) observeLocked(busy map[int]bool, now int64) bool {
	if s.qttl <= 0 {
		return false
	}
	changed, fresh := false, 0
	for p, on := range busy {
		if !on || !s.trackableLocked(p) {
			continue
		}
		e := s.legacy[p]
		if e == nil {
			e = &PortSeen{}
			s.legacy[p] = e
		}
		if now-e.Listening >= stampGranularity {
			if s.quarantineLevelLocked(p, now) < 2 {
				fresh++
			}
			if e.Listening == 0 {
				e.First = now
			}
			e.Listening = now
			changed = true
		}
	}
	if changed {
		s.histDirty = true
	}
	if fresh > observeBurstAlert {
		s.opt.Logf("告警: 一次观察到 %d 个新的「非租约却在监听」的池端口 (正常每分钟 0-2 个); 可能有人拿共享 token 批量抢注池端口", fresh)
	}
	return changed
}

// stampIssuedLocked 记下「这个端口刚作为临时端口发给了老客户端」。
func (s *Store) stampIssuedLocked(p int, now int64) {
	if s.qttl <= 0 {
		return
	}
	e := s.legacy[p]
	if e == nil {
		e = &PortSeen{}
		s.legacy[p] = e
	}
	if now-e.Issued >= stampGranularity {
		e.Issued = now
		s.histDirty = true
	}
}

// pruneLegacyLocked 删掉早已出了隔离期的痕迹。
func (s *Store) pruneLegacyLocked(now int64) {
	if s.qttl <= 0 {
		return
	}
	cutoff := now - s.qttl - stampGranularity
	for p, e := range s.legacy {
		if e.Listening <= cutoff && e.Issued <= cutoff {
			delete(s.legacy, p)
			s.histDirty = true
		}
	}
}

// quarantineLevelLocked 0 = 不在隔离期; 1 = 隔离期内只作为临时端口发出过 (从没见过在监听:
// 多半没注册成功, 或只是被刷接口); 2 = 隔离期内见过它在监听 (确有老客户端在用, 可能随时回来)。
func (s *Store) quarantineLevelLocked(p int, now int64) int {
	if s.qttl <= 0 {
		return 0
	}
	e := s.legacy[p]
	if e == nil {
		return 0
	}
	cutoff := now - s.qttl - stampGranularity
	switch {
	case e.Listening > cutoff:
		return 2
	case e.Issued > cutoff:
		return 1
	}
	return 0
}

// Quarantined 当前处于隔离期的端口数 (listening = 其中见过在监听的), 用于启动日志。
func (s *Store) Quarantined() (total, listening int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opt.Now().Unix()
	for p := range s.legacy {
		switch s.quarantineLevelLocked(p, now) {
		case 2:
			listening++
			total++
		case 1:
			total++
		}
	}
	return total, listening
}

// TokenForPort 给 frps NewProxy 插件用: 端口属于某条粘性租约 → (令牌, true)。
// 无锁、无磁盘 I/O, 可在任意并发下调用。
func (s *Store) TokenForPort(port int) (string, bool) {
	m := s.tokens.Load()
	if m == nil {
		return "", false
	}
	tok, ok := (*m)[port]
	return tok, ok
}

// persistLocked 原子落盘: tmp(0600)→write→fsync→(旧文件滚成 .bak)→rename→fsync(dir)。
// .bak 也是原子替换的 (先硬链/复制到临时名再 rename), 任何时刻都不会出现「没有 .bak」的窗口。
func (s *Store) persistLocked() error {
	if s.opt.ReadOnly {
		return errors.New("租约库以只读方式打开")
	}
	all := make(map[string]*Lease, len(s.byID)+len(s.parked))
	for id, l := range s.parked {
		all[id] = l
	}
	for id, l := range s.byID {
		all[id] = l
	}
	ff := fileFormat{Version: fileVersion, Leases: all}
	if s.legacySince != 0 || len(s.legacy) > 0 {
		ff.Legacy = &legacyFile{Since: s.legacySince, Ports: s.legacy}
	}
	b, err := json.MarshalIndent(ff, "", " ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.opt.Path)
	tmp, err := writeTemp(dir, ".leases-*.tmp", b)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // rename 成功后这里是 no-op

	if _, err := os.Stat(s.opt.Path); err == nil {
		if err := s.rotateBak(dir); err != nil {
			s.opt.Logf("租约库: 更新 .bak 失败(%v), 继续写主文件", err)
		}
	}
	if err := os.Rename(tmp, s.opt.Path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	s.histDirty, s.statsDirty = false, false
	return nil
}

func (s *Store) rotateBak(dir string) error {
	bakTmp := s.opt.Path + ".bak.tmp"
	_ = os.Remove(bakTmp)
	if err := os.Link(s.opt.Path, bakTmp); err != nil {
		// 不支持硬链的文件系统: 退回复制
		b, rerr := os.ReadFile(s.opt.Path)
		if rerr != nil {
			return rerr
		}
		t, werr := writeTemp(dir, ".leases-bak-*.tmp", b)
		if werr != nil {
			return werr
		}
		bakTmp = t
	}
	if err := os.Rename(bakTmp, s.opt.Path+".bak"); err != nil {
		os.Remove(bakTmp)
		return err
	}
	return nil
}

func writeTemp(dir, pattern string, b []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := f.Name()
	fail := func(err error) (string, error) {
		f.Close()
		os.Remove(name)
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

type Result struct {
	Lease    Lease
	New      bool // 端口/code 与这个 installId 之前拿到的不同 (首次分配 或 换了端口) → 客户端要提示去 wxbot 重贴
	Rotated  bool
	PortBusy bool // 端口此刻在监听 (多半是本机上次的僵尸隧道, ≤~70s 释放) → 客户端原地等, 不换端口
}

// Acquire 同 installId 永远返回同一租约 (同端口/凭据/令牌/code 原串); 新 installId 分配一个空闲端口。
func (s *Store) Acquire(installID, hostHash string) (Result, error) {
	if NormalizeInstallID(installID) != installID {
		return Result{}, errors.New("installId 非法")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opt.Now().Unix()
	busy := s.busy()
	s.observeLocked(busy, now) // 只进内存, 随本次落盘一起写

	if l, ok := s.byID[installID]; ok {
		snapshot := *l
		recoded := s.refreshCodeLocked(l)
		l.LastIssuedAt, l.LastActiveAt, l.Issues = now, now, l.Issues+1
		if hostHash != "" {
			l.HostHash = hostHash
		}
		if busy[l.Port] && l.OnlineAt == 0 {
			l.OnlineAt = now
		}
		if recoded {
			if err := s.persistLocked(); err != nil {
				*l = snapshot // 新封的 code 没存住: 回滚, 不发没存住的东西 (否则重启后又是另一串)
				return Result{}, err
			}
		} else {
			// 端口/凭据/令牌/code 早已落盘, 这次只改了记账: 留在内存, 由 Sweep 合并落盘 (SEC-5:
			// 以前每次命中都重写 + fsync 整个文件, 刷同一个 installId 就能把 provisiond 拖死)。
			s.statsDirty = true
		}
		return Result{Lease: *l, PortBusy: busy[l.Port]}, nil
	}

	port, evictID, err := s.pickLeasePortLocked(busy, now, true)
	if err != nil {
		return Result{}, err
	}
	user, pass, tok, err := newCreds()
	if err != nil {
		return Result{}, err
	}
	l := &Lease{InstallID: installID, Port: port, User: user, Pass: pass, Token: tok,
		HostHash: hostHash, CreatedAt: now, LastIssuedAt: now, LastActiveAt: now, Issues: 1}
	l.CodeFor = s.opt.Coder.Fingerprint(l.Port, l.User, l.Pass)
	l.Code = s.opt.Coder.Encode(l.Port, l.User, l.Pass)

	var evicted *Lease
	if evictID != "" {
		evicted = s.byID[evictID]
		delete(s.byID, evictID)
		delete(s.byPort, evicted.Port)
	}
	parked, wasParked := s.parked[installID]
	delete(s.parked, installID)
	s.byID[installID], s.byPort[port] = l, installID
	hold, held := s.holds[port]
	delete(s.holds, port)
	if err := s.persistLocked(); err != nil {
		delete(s.byID, installID)
		delete(s.byPort, port)
		if held {
			s.holds[port] = hold
		}
		if evicted != nil {
			s.byID[evictID], s.byPort[evicted.Port] = evicted, evictID
		}
		if wasParked {
			s.parked[installID] = parked
		}
		return Result{}, err
	}
	if evicted != nil {
		why := "闲置超过 SoftTTL"
		if evicted.OnlineAt == 0 {
			why = "从没上过线"
		}
		s.opt.Logf("租约: 端口池满, 挤掉 id=%s (端口 %d, %s, 上次活跃 %s)", ShortID(evictID), evicted.Port, why,
			time.Unix(evicted.LastActiveAt, 0).Format(time.RFC3339))
	}
	s.publishLocked()
	return Result{Lease: *l, New: true}, nil
}

// refreshCodeLocked payload/封装密钥 没变就沿用原 code 串; 变了(改了 frpServerAddr / 换了封装公钥 /
// 开关了封装)才重新封 —— 解出来的 host/port/user/pass 仍一样。
func (s *Store) refreshCodeLocked(l *Lease) (recoded bool) {
	fp := s.opt.Coder.Fingerprint(l.Port, l.User, l.Pass)
	if l.Code == "" || l.CodeFor != fp {
		l.Code, l.CodeFor = s.opt.Coder.Encode(l.Port, l.User, l.Pass), fp
		return true
	}
	return false
}

// Rotate 客户端等了 ~150s 端口仍被别人占着(老客户端/抢注/非 frps 进程)时才调用。服务端自己复核端口
// 确实在监听, 否则拒绝 (ErrPortNotBusy, 避免无谓换码)。换端口时 user/pass/leaseToken 一并换新, code 会变
// → 客户端必须提示用户去 wxbot 重贴。★凭据不能沿用: wxbot 里旧 code 还会拿旧 user/pass 去连旧端口,
// 而旧端口已不受保护、谁都能注册 —— 沿用就等于把新端口的口令送给旧端口上的人 (SEC-3)。
func (s *Store) Rotate(installID string) (Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.byID[installID]
	if !ok {
		return Result{}, ErrNoLease
	}
	now := s.opt.Now().Unix()
	busy := s.busy()
	s.observeLocked(busy, now)
	if !busy[l.Port] {
		return Result{Lease: *l}, ErrPortNotBusy
	}
	port, _, err := s.pickLeasePortLocked(busy, now, false)
	if err != nil {
		return Result{}, err
	}
	user, pass, tok, err := newCreds()
	if err != nil {
		return Result{}, err
	}
	snapshot := *l
	old := l.Port
	l.Port, l.User, l.Pass, l.Token, l.OnlineAt = port, user, pass, tok, 0
	l.CodeFor = s.opt.Coder.Fingerprint(l.Port, l.User, l.Pass)
	l.Code = s.opt.Coder.Encode(l.Port, l.User, l.Pass)
	l.LastIssuedAt, l.LastActiveAt, l.Issues, l.Rotations = now, now, l.Issues+1, l.Rotations+1
	delete(s.byPort, old)
	s.byPort[port] = installID
	hold, held := s.holds[port]
	delete(s.holds, port)
	if err := s.persistLocked(); err != nil {
		delete(s.byPort, port)
		*l = snapshot
		s.byPort[old] = installID
		if held {
			s.holds[port] = hold
		}
		return Result{}, err
	}
	s.publishLocked()
	return Result{Lease: *l, New: true, Rotated: true}, nil
}

// PickEphemeral 给老客户端(无 installId)的非粘性随机端口: 避开租约端口/保留端口/正在监听的端口,
// 并在 HoldTTL 内不再分给别人; 尽量避开隔离期内别的老客户端用过的端口 (它们可能睡醒回来)。
// 发出的端口记入隔离痕迹 (只进内存, 由每分钟的 Sweep 合并落盘; 从不因磁盘问题拒发)。
func (s *Store) PickEphemeral() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opt.Now().Unix()
	busy := s.busy()
	s.observeLocked(busy, now)
	port := s.pickEphemeralLocked(busy, now)
	if port == 0 {
		return 0, ErrPoolExhausted
	}
	s.holds[port] = now + int64(s.opt.HoldTTL/time.Second)
	s.stampIssuedLocked(port, now)
	return port, nil
}

func (s *Store) busy() map[int]bool {
	if s.opt.Busy == nil {
		return map[int]bool{}
	}
	if b := s.opt.Busy(); b != nil {
		return b
	}
	return map[int]bool{}
}

// freePortsLocked 池内空闲端口: 非保留、不在监听、不属于租约; honorHolds=true 再排除 hold 中的;
// 只要隔离级别 ≤ maxQ 的 (见 quarantineLevelLocked)。
func (s *Store) freePortsLocked(busy map[int]bool, now int64, honorHolds bool, maxQ int) []int {
	var free []int
	for p := s.opt.PortStart; p <= s.opt.PortEnd; p++ {
		if s.opt.Reserved[p] || busy[p] {
			continue
		}
		if _, leased := s.byPort[p]; leased {
			continue
		}
		if honorHolds {
			if exp, held := s.holds[p]; held && exp > now {
				continue
			}
		}
		if s.quarantineLevelLocked(p, now) > maxQ {
			continue
		}
		free = append(free, p)
	}
	return free
}

// pickEphemeralLocked 老客户端的临时端口 (随机 = 端口不可枚举)。偏好顺序: 不在 hold 且没有隔离痕迹 →
// 只发出过 → 见过在监听 → 实在没有才用 hold 中的。永远不碰租约端口。0 = 没有。
func (s *Store) pickEphemeralLocked(busy map[int]bool, now int64) int {
	for _, c := range []struct {
		holds bool
		maxQ  int
	}{{true, 0}, {true, 1}, {true, 2}, {false, 2}} {
		if free := s.freePortsLocked(busy, now, c.holds, c.maxQ); len(free) > 0 {
			return free[randInt(len(free))]
		}
	}
	return 0
}

// pickLeasePortLocked 给【新】粘性租约端口 (新租约 / Rotate)。顺序 (代价从小到大):
//  1. 空闲、不在 hold、不在隔离期 (随机); 隔离关闭时 hold 中的也行 (与未加隔离前一致);
//  2. allowEvict: 挤掉一条不在监听的租约 —— 先挤「从没上过线且建了超过 PendingTTL」的 (多半是编出来刷池子的),
//     再挤「闲置超过 SoftTTL」的; 各自挑最久未活跃的;
//  3. 隔离期内【只发出过、从没见过在监听】且不在 hold 的端口, 发出最早的先用;
//  4. 剩下的「有代价」的端口里代价最小的 (见 lessCostlyLocked): 先 hold 中的 (刚发给老客户端, hold 只是 2 分钟礼让;
//     否则刷老接口就能让新客户端一直 503, 审查 SEC-6), 再隔离期内见过在监听、「监听历史最短」的 (多半是一闪而过的
//     抢注, 而不是长期在用的老客户端; 否则抢注几秒就能让新客户 30 天拿不到租约, 审查 SEC-4)。
//
// 1/3/4 都要从老客户端的可用端口里拿: 拿完后必须还剩 > LegacyReserve 个, 否则只能走 2 (挤租约) 或 503。
func (s *Store) pickLeasePortLocked(busy map[int]bool, now int64, allowEvict bool) (port int, evictID string, err error) {
	canTake := s.opt.LegacyReserve <= 0 || len(s.freePortsLocked(busy, now, false, 2)) > s.opt.LegacyReserve
	if canTake {
		if free := s.freePortsLocked(busy, now, true, 0); len(free) > 0 {
			return free[randInt(len(free))], "", nil
		}
		if s.qttl <= 0 {
			if free := s.freePortsLocked(busy, now, false, 0); len(free) > 0 {
				return free[randInt(len(free))], "", nil
			}
		}
	}
	if allowEvict {
		if victim := s.evictionVictimLocked(busy, now); victim != nil {
			return victim.Port, victim.InstallID, nil
		}
	}
	if !canTake {
		s.opt.Logf("告警: 新租约会占用给老客户端预留的端口 (预留 %d 个), 拒绝分配", s.opt.LegacyReserve)
		return 0, "", ErrPoolExhausted
	}
	if free := s.freePortsLocked(busy, now, true, 1); len(free) > 0 {
		best := free[0]
		for _, p := range free[1:] {
			if s.legacy[p] != nil && (s.legacy[best] == nil || s.legacy[p].Issued < s.legacy[best].Issued) {
				best = p
			}
		}
		s.opt.Logf("告警: 不在隔离期的空闲端口已用完, 新租约改用隔离期内只发出过、从没见过在监听的端口 %d", best)
		return best, "", nil
	}
	if free := s.freePortsLocked(busy, now, false, 2); len(free) > 0 {
		best := free[0]
		for _, p := range free[1:] {
			if s.lessCostlyLocked(p, best, now) {
				best = p
			}
		}
		if s.quarantineLevelLocked(best, now) < 2 {
			s.opt.Logf("告警: 空闲端口只剩刚发给老客户端的 (hold 中), 新租约改用端口 %d", best)
		} else {
			s.opt.Logf("告警: 池内只剩隔离期内见过在监听的端口, 新租约改用其中监听历史最短的 %d (老客户端若回来会被判撞车)", best)
		}
		return best, "", nil
	}
	return 0, "", ErrPoolExhausted
}

// lessCostlyLocked 新租约的最后退路里, 端口 a 是否比 b 代价更小: 隔离级别低的先 (从没见过在监听 < 见过);
// 同为没见过在监听 → hold 先到期的 (= 先发出去的) 先; 同为见过在监听 → 监听历史 (Listening-First) 短的先,
// 再同 → 最近一次见到更早的先。
func (s *Store) lessCostlyLocked(a, b int, now int64) bool {
	la, lb := s.quarantineLevelLocked(a, now), s.quarantineLevelLocked(b, now)
	if la != lb {
		return la < lb
	}
	if la < 2 {
		return s.holds[a] < s.holds[b]
	}
	ea, eb := s.legacy[a], s.legacy[b]
	if sa, sb := ea.Listening-ea.First, eb.Listening-eb.First; sa != sb {
		return sa < sb
	}
	return ea.Listening < eb.Listening
}

// evictionVictimLocked 池满时可被新租约挤掉的租约 (端口不在监听、端口不是老客户端在用的):
// 先「从没上过线且建了超过 PendingTTL」, 再「闲置超过 SoftTTL」; 同类里挑最久未活跃的。nil = 没有。
func (s *Store) evictionVictimLocked(busy map[int]bool, now int64) *Lease {
	soft := now - int64(s.opt.SoftTTL/time.Second)
	pending := now - int64(s.opt.PendingTTL/time.Second)
	var victim *Lease
	victimPending := false
	for _, l := range s.byID {
		if busy[l.Port] || s.quarantineLevelLocked(l.Port, now) >= 2 {
			continue
		}
		isPending := l.OnlineAt == 0 && l.CreatedAt <= pending
		if !isPending && l.LastActiveAt > soft {
			continue
		}
		switch {
		case victim == nil, isPending && !victimPending:
		case isPending == victimPending && less(victim, l):
		default:
			continue
		}
		victim, victimPending = l, isPending
	}
	return victim
}

// Sweep 定时(每分钟)调用。端口在监听 → 续 LastActiveAt (隧道在线 = 客户端还活着, 哪怕几个月没重启);
// 超过 HardTTL 且不在监听 → 删除; 过期的 hold 清掉; 记下在监听的非租约端口 (老客户端隔离痕迹),
// 清掉出了隔离期的痕迹。只有变化超过 1h 才落盘, 避免频繁写。touched/removed 只统计租约。
func (s *Store) Sweep() (touched, removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opt.Now().Unix()
	for p, exp := range s.holds {
		if exp <= now {
			delete(s.holds, p)
		}
	}
	busy := s.busy()
	s.observeLocked(busy, now)
	s.pruneLegacyLocked(now)
	hard := int64(s.opt.HardTTL / time.Second)
	type change struct {
		l   *Lease
		old Lease
	}
	var touchedList []change
	removedActive := map[string]*Lease{}
	removedParked := map[string]*Lease{}
	for id, l := range s.byID {
		if busy[l.Port] {
			if now-l.LastActiveAt > 3600 || l.OnlineAt == 0 {
				touchedList = append(touchedList, change{l, *l})
				l.LastActiveAt = now
				if l.OnlineAt == 0 {
					l.OnlineAt = now
				}
			}
			continue
		}
		if now-l.LastActiveAt > hard {
			removedActive[id] = l
			delete(s.byID, id)
			delete(s.byPort, l.Port)
		}
	}
	for id, l := range s.parked {
		if now-l.LastActiveAt > hard {
			removedParked[id] = l
			delete(s.parked, id)
		}
	}
	touched, removed = len(touchedList), len(removedActive)+len(removedParked)
	if touched == 0 && removed == 0 && !s.histDirty && !s.statsDirty {
		return 0, 0, nil
	}
	if err = s.persistLocked(); err != nil {
		for _, c := range touchedList {
			*c.l = c.old
		}
		for id, l := range removedActive {
			s.byID[id], s.byPort[l.Port] = l, id
		}
		for id, l := range removedParked {
			s.parked[id] = l
		}
		return 0, 0, err
	}
	for id, l := range removedActive {
		s.opt.Logf("租约: 删除 id=%s 端口 %d (闲置超过 %d 天且端口不在监听)", ShortID(id), l.Port, int(s.opt.HardTTL.Hours()/24))
	}
	for id := range removedParked {
		s.opt.Logf("租约: 删除暂存 id=%s (闲置超过 %d 天)", ShortID(id), int(s.opt.HardTTL.Hours()/24))
	}
	if len(removedActive) > 0 {
		s.publishLocked()
	}
	return touched, removed, nil
}

// Has 这个 installId 当前有没有生效租约 (provisiond 用它区分「老租约命中」与「要新建租约」来限流)。
func (s *Store) Has(installID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.byID[installID]
	return ok
}

// Flush 把只在内存里的变化 (记账 / 老客户端端口痕迹) 立即落盘; 没有变化就什么也不做。退出前调用。
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.histDirty && !s.statsDirty {
		return nil
	}
	return s.persistLocked()
}

// Count 返回 (生效租约数, 暂存租约数), 用于启动日志。
func (s *Store) Count() (active, parked int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID), len(s.parked)
}

// ListeningPorts 解析 /proc/net/tcp 与 tcp6 里 state=0A(LISTEN) 的本地端口。
// frps 监听 *:port 是双栈 v6 socket, 只读 tcp 会漏。
// 文件不存在(非 Linux)时返回空集 —— 调用方应在启动时用 ProcNetReadable 告警。
func ListeningPorts(files ...string) map[int]bool {
	if len(files) == 0 {
		files = []string{"/proc/net/tcp", "/proc/net/tcp6"}
	}
	out := map[int]bool{}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		parseProcNet(fh, out)
		fh.Close()
	}
	return out
}

func parseProcNet(r io.Reader, out map[int]bool) {
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first { // 表头
			first = false
			continue
		}
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 || fs[3] != "0A" {
			continue
		}
		i := strings.LastIndexByte(fs[1], ':')
		if i < 0 {
			continue
		}
		if p, err := strconv.ParseUint(fs[1][i+1:], 16, 16); err == nil {
			out[int(p)] = true
		}
	}
}

// ProcNetReadable 本机能否读到 /proc/net/tcp6 (读不到 = 「端口在监听」检查形同虚设)。
func ProcNetReadable() bool {
	f, err := os.Open("/proc/net/tcp6")
	if err != nil {
		f, err = os.Open("/proc/net/tcp")
		if err != nil {
			return false
		}
	}
	f.Close()
	return true
}

// Fingerprint code 指纹: sha256(host|port|user|pass|sealID)。sealID 表示封装方式(公钥或"plain")。
func Fingerprint(host string, port int, user, pass, sealID string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%s|%s", host, port, user, pass, sealID)))
	return hex.EncodeToString(h[:])
}

// newCreds 一组全新的 socks5 user/pass + leaseToken (新租约 / Rotate 用)。
func newCreds() (user, pass, token string, err error) {
	u, err1 := randHex(5)
	p, err2 := randHex(16)
	t, err3 := randHex(16)
	if err := errors.Join(err1, err2, err3); err != nil {
		return "", "", "", fmt.Errorf("生成随机凭据失败: %w", err)
	}
	return "u_" + u, p, t, nil
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}
