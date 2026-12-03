package ui

import (
	"math"
	"sync"
	"time"
)

// RateLimitResult reports whether a request is allowed and the Retry-After seconds if denied.
type RateLimitResult struct {
	Allowed           bool
	RetryAfterSeconds int
}

// RateLimiter checks fixed-window limits.
type RateLimiter interface {
	Consume(key string, limit int, window time.Duration) RateLimitResult
}

type bucket struct {
	count   int
	limit   int
	resetAt time.Time
}

// MemoryRateLimiter is a thread-safe bounded fixed-window in-memory rate limiter.
// Limits are enforced per replica (A4-3); eviction drops expired buckets first
// and then the earliest-expiring non-throttled bucket so active throttled
// attackers cannot evict their own lockout by flooding random keys.
type MemoryRateLimiter struct {
	mu      sync.Mutex
	maxKeys int
	now     func() time.Time
	buckets map[string]*bucket
}

func NewMemoryRateLimiter(maxKeys int) *MemoryRateLimiter {
	if maxKeys <= 0 {
		maxKeys = 10_000
	}
	return &MemoryRateLimiter{
		maxKeys: maxKeys,
		now:     time.Now,
		buckets: make(map[string]*bucket),
	}
}

func (m *MemoryRateLimiter) Consume(key string, limit int, window time.Duration) RateLimitResult {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	b, ok := m.buckets[key]
	if !ok || !now.Before(b.resetAt) {
		if !ok && len(m.buckets) >= m.maxKeys {
			m.pruneLocked(now)
		}
		m.buckets[key] = &bucket{count: 1, limit: limit, resetAt: now.Add(window)}
		return RateLimitResult{Allowed: true}
	}
	b.limit = limit
	if b.count >= limit {
		secs := int(math.Ceil(b.resetAt.Sub(now).Seconds()))
		if secs < 1 {
			secs = 1
		}
		return RateLimitResult{Allowed: false, RetryAfterSeconds: secs}
	}
	b.count++
	return RateLimitResult{Allowed: true}
}

func (m *MemoryRateLimiter) pruneLocked(now time.Time) {
	for k, b := range m.buckets {
		if !now.Before(b.resetAt) {
			delete(m.buckets, k)
		}
	}
	for len(m.buckets) >= m.maxKeys {
		// Prefer evicting the earliest-expiring non-throttled bucket so active
		// throttled keys stay pinned in memory until their window naturally resets.
		var (
			victimKey        string
			victimReset      time.Time
			victimThrottled  = true
			haveVictim       bool
		)
		for k, b := range m.buckets {
			throttled := b.count >= b.limit
			if !haveVictim {
				victimKey, victimReset, victimThrottled, haveVictim = k, b.resetAt, throttled, true
				continue
			}
			if victimThrottled && !throttled {
				victimKey, victimReset, victimThrottled = k, b.resetAt, false
				continue
			}
			if throttled == victimThrottled && b.resetAt.Before(victimReset) {
				victimKey, victimReset = k, b.resetAt
			}
		}
		if !haveVictim {
			break
		}
		delete(m.buckets, victimKey)
	}
}
