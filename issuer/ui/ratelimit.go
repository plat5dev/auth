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
	resetAt time.Time
}

// MemoryRateLimiter is a thread-safe bounded fixed-window in-memory rate limiter.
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
		m.buckets[key] = &bucket{count: 1, resetAt: now.Add(window)}
		return RateLimitResult{Allowed: true}
	}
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
		for k := range m.buckets {
			delete(m.buckets, k)
			break
		}
	}
}
