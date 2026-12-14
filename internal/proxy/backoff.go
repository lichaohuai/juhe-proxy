package proxy

import (
	"math/rand"
	"sync"
	"time"
)

// defaultBackoff 是连不上时的重试间隔(第 1、2、3… 次)，之后一直按最后一档重试，永不放弃。
var defaultBackoff = []time.Duration{
	1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
	16 * time.Second, 30 * time.Second, 60 * time.Second,
}

// backoffJitter 是抖动比例(±20%)，避免大量客户端在服务端恢复的同一秒一起涌上来。
const backoffJitter = 0.2

var (
	jitterMu  sync.Mutex
	jitterRnd = rand.New(rand.NewSource(time.Now().UnixNano()))
)

// randUnit 返回 [0,1) 的随机数(非密码学用途)。
func randUnit() float64 {
	jitterMu.Lock()
	defer jitterMu.Unlock()
	return jitterRnd.Float64()
}

// backoffDelay 返回第 attempt 次(从 1 开始)重试前的等待时间：按 schedule 取档，超出取最后一档，
// 再乘以 [1-jitter, 1+jitter) 的随机系数。rnd 为 nil 时用内置随机源。
func backoffDelay(attempt int, schedule []time.Duration, jitter float64, rnd func() float64) time.Duration {
	if len(schedule) == 0 {
		schedule = defaultBackoff
	}
	if attempt < 1 {
		attempt = 1
	}
	if attempt > len(schedule) {
		attempt = len(schedule)
	}
	base := schedule[attempt-1]
	if jitter <= 0 {
		return base
	}
	if rnd == nil {
		rnd = randUnit
	}
	f := 1 - jitter + 2*jitter*rnd()
	return time.Duration(float64(base) * f)
}
