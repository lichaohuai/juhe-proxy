package main

// 发码接口限流 (COMPAT-1 / SEC-1 / SEC-5 / SEC-6)。
//
// /api/provision 是公网明文接口、开放模式不要授权码, 谁都能调:
//   - 每个来源 IP 每分钟最多 perIPPerMinute 次 (含老客户端), 超了回 429;
//   - 新建粘性租约 (installId 以前没见过) 另有两道: 每个来源 IP 每小时 newLeasesPerIPPerHour 条, 全局每小时
//     newLeasesPerHour 条 —— 编 installId 刷租约只能慢慢刷, 刷不满端口池 (池子本身还给老客户端留了预留口)。
//
// 令牌桶: 容量 = 每个周期的配额 (允许一次性用完), 按周期匀速回填。只在内存, 重启清零无妨。
// 来源 IP = TCP 对端地址; 只有对端是本机回环 (= 本机 nginx 反代的 HTTPS 入口) 时才信 X-Real-IP,
// 否则公网直连 :8088 的人可以随便伪造这个头。

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// RateLimitConfig 发码接口限流 (全部可选; 0 = 用默认值, 负数 = 这一项不限)。
type RateLimitConfig struct {
	Disabled              bool `json:"disabled"`
	PerIPPerMinute        int  `json:"perIPPerMinute"`        // 默认 60
	NewLeasesPerIPPerHour int  `json:"newLeasesPerIPPerHour"` // 默认 10
	NewLeasesPerHour      int  `json:"newLeasesPerHour"`      // 默认 60 (全局)
}

const (
	defaultPerIPPerMinute        = 60
	defaultNewLeasesPerIPPerHour = 10
	defaultNewLeasesPerHour      = 60
	limiterPruneAt               = 4096    // 桶数超过它时清掉已回满的桶
	limiterHardCap               = 1 << 16 // 仍超过它 (大量伪造来源) 就整表重置, 内存有上界
)

type limits struct {
	req, newPerIP, newGlobal *rateLimiter // nil = 不限
}

func newLimits(c *RateLimitConfig, now func() time.Time) *limits {
	if c != nil && c.Disabled {
		return &limits{}
	}
	var cfg RateLimitConfig
	if c != nil {
		cfg = *c
	}
	pick := func(v, def int) int {
		if v == 0 {
			return def
		}
		return v
	}
	return &limits{
		req:       newRateLimiter(pick(cfg.PerIPPerMinute, defaultPerIPPerMinute), time.Minute, now),
		newPerIP:  newRateLimiter(pick(cfg.NewLeasesPerIPPerHour, defaultNewLeasesPerIPPerHour), time.Hour, now),
		newGlobal: newRateLimiter(pick(cfg.NewLeasesPerHour, defaultNewLeasesPerHour), time.Hour, now),
	}
}

type tokenBucket struct {
	tokens float64
	last   time.Time
	denied bool // 上一次被拒后还没放行过 (拒绝日志只打每轮第一条)
}

type rateLimiter struct {
	mu      sync.Mutex
	rate    float64 // 每秒回填
	burst   float64
	now     func() time.Time
	buckets map[string]*tokenBucket
}

// newRateLimiter perPeriod <= 0 → nil (不限)。
func newRateLimiter(perPeriod int, period time.Duration, now func() time.Time) *rateLimiter {
	if perPeriod <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{rate: float64(perPeriod) / period.Seconds(), burst: float64(perPeriod), now: now,
		buckets: map[string]*tokenBucket{}}
}

// allow 取一个令牌。firstDenial = 这是一轮连续拒绝里的第一次 (调用方据此打一条日志, 不刷屏)。
func (l *rateLimiter) allow(key string) (ok, firstDenial bool) {
	if l == nil {
		return true, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= limiterPruneAt {
			l.pruneLocked(now)
		}
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		b.denied = false
		return true, false
	}
	first := !b.denied
	b.denied = true
	return false, first
}

// peek 不取令牌, 只看现在能不能取 (两道限流要么都扣要么都不扣)。
func (l *rateLimiter) peek(key string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		return true
	}
	l.refill(b, l.now())
	return b.tokens >= 1
}

func (l *rateLimiter) refill(b *tokenBucket, now time.Time) {
	if d := now.Sub(b.last).Seconds(); d > 0 {
		b.tokens += d * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.last = now
}

func (l *rateLimiter) pruneLocked(now time.Time) {
	for k, b := range l.buckets {
		l.refill(b, now)
		if b.tokens >= l.burst {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= limiterHardCap {
		l.buckets = map[string]*tokenBucket{}
	}
}

// clientIP 限流用的来源 IP。只有对端是回环 (本机 nginx 反代) 时才采信 X-Real-IP。
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if x := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); x != nil {
			return x.String()
		}
	}
	return host
}
