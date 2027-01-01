package ratelimit

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

const defaultSweepInterval = 1 * time.Minute

type windowBucket struct {
	timestamps []time.Time
	expiresAt  time.Time
}

// MemoryLimiter implements Limiter with an in-process sliding-window log and
// opportunistic expiration sweeps (no background goroutines).
type MemoryLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*windowBucket
	lastSweep time.Time
}

var _ Limiter = (*MemoryLimiter)(nil)

// NewMemoryLimiter returns an in-process sliding-window Limiter.
func NewMemoryLimiter() *MemoryLimiter {
	return &MemoryLimiter{
		buckets:   make(map[string]*windowBucket),
		lastSweep: time.Now(),
	}
}

// Allow checks and records a request against the sliding window defined by
// limit and window for key.
func (m *MemoryLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if err := validateAllowArgs(key, limit, window); err != nil {
		return false, 0, err
	}

	now := time.Now()
	cutoff := now.Add(-window)
	trimmedKey := strings.TrimSpace(key)

	m.mu.Lock()
	defer m.mu.Unlock()

	if now.Sub(m.lastSweep) >= defaultSweepInterval {
		for k, b := range m.buckets {
			if !now.Before(b.expiresAt) {
				delete(m.buckets, k)
			}
		}
		m.lastSweep = now
	}

	bucket, ok := m.buckets[trimmedKey]
	if !ok {
		bucket = &windowBucket{}
		m.buckets[trimmedKey] = bucket
	}

	// Prune timestamps at or before the window cutoff.
	firstValid := 0
	for firstValid < len(bucket.timestamps) && !bucket.timestamps[firstValid].After(cutoff) {
		firstValid++
	}
	if firstValid > 0 {
		remaining := len(bucket.timestamps) - firstValid
		if remaining == 0 {
			bucket.timestamps = bucket.timestamps[:0]
		} else {
			copy(bucket.timestamps, bucket.timestamps[firstValid:])
			bucket.timestamps = bucket.timestamps[:remaining]
		}
	}

	bucket.expiresAt = now.Add(window)

	if len(bucket.timestamps) < limit {
		bucket.timestamps = append(bucket.timestamps, now)
		return true, 0, nil
	}

	retryAfter = max(bucket.timestamps[0].Add(window).Sub(now), time.Millisecond)

	return false, retryAfter, nil
}

type memoryCacheEntry struct {
	value     []byte
	expiresAt time.Time
}

// MemoryCache implements Cache in memory with cloned byte slices and
// opportunistic expiration sweeps (no background goroutines).
type MemoryCache struct {
	mu        sync.RWMutex
	entries   map[string]memoryCacheEntry
	lastSweep time.Time
}

var _ Cache = (*MemoryCache)(nil)

// NewMemoryCache returns an in-process short-TTL Cache.
func NewMemoryCache() *MemoryCache {
	return &MemoryCache{
		entries:   make(map[string]memoryCacheEntry),
		lastSweep: time.Now(),
	}
}

// Get returns a defensive copy of the cached value for key if present and
// unexpired.
func (c *MemoryCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	trimmedKey := strings.TrimSpace(key)
	if trimmedKey == "" {
		return nil, false, errors.New("ratelimit: cache key is required")
	}

	now := time.Now()

	c.mu.RLock()
	entry, ok := c.entries[trimmedKey]
	c.mu.RUnlock()

	if !ok || !now.Before(entry.expiresAt) {
		return nil, false, nil
	}

	return slices.Clone(entry.value), true, nil
}

// Set stores a defensive copy of value under key with a positive expiration
// duration.
func (c *MemoryCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	trimmedKey := strings.TrimSpace(key)
	if trimmedKey == "" {
		return errors.New("ratelimit: cache key is required")
	}
	if ttl <= 0 {
		return errors.New("ratelimit: cache ttl must be positive")
	}

	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if now.Sub(c.lastSweep) >= defaultSweepInterval {
		for k, entry := range c.entries {
			if !now.Before(entry.expiresAt) {
				delete(c.entries, k)
			}
		}
		c.lastSweep = now
	}

	c.entries[trimmedKey] = memoryCacheEntry{
		value:     slices.Clone(value),
		expiresAt: now.Add(ttl),
	}

	return nil
}

// Delete removes all non-empty keys from the in-memory cache.
func (c *MemoryCache) Delete(ctx context.Context, keys ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, key := range keys {
		if trimmed := strings.TrimSpace(key); trimmed != "" {
			delete(c.entries, trimmed)
		}
	}

	return nil
}
