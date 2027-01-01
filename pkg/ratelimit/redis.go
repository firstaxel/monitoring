package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const defaultRedisRateLimitPrefix = "ratelimit:"

// slidingWindowScript atomically removes expired entries, checks the active
// window count, inserts accepted requests, and returns {allowed, retryAfterMs}.
// Rejected requests are not recorded so blocked callers do not extend their
// own lockout window.
var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local t = redis.call("TIME")
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]
local cutoff = now - window

redis.call("ZREMRANGEBYSCORE", key, "-inf", cutoff)
local count = redis.call("ZCARD", key)

if count < limit then
	redis.call("ZADD", key, now, member)
	redis.call("PEXPIRE", key, window)
	return {1, 0}
end

local oldest = redis.call("ZRANGE", key, 0, 0, "WITHSCORES")
local retry_ms = window
if #oldest == 2 then
	retry_ms = math.ceil((tonumber(oldest[2]) + window) - now)
	if retry_ms < 1 then
		retry_ms = 1
	end
end
redis.call("PEXPIRE", key, window)
return {0, retry_ms}
`)

// NewRedisClient parses redisURL, constructs a Redis client, and verifies
// connectivity with PING.
func NewRedisClient(ctx context.Context, redisURL string) (*redis.Client, error) {
	trimmed := strings.TrimSpace(redisURL)
	if trimmed == "" {
		return nil, errors.New("ratelimit: redis url is required")
	}

	opts, err := redis.ParseURL(trimmed)
	if err != nil {
		return nil, fmt.Errorf("ratelimit: parse redis url: %w", err)
	}

	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ratelimit: ping redis: %w", err)
	}

	return client, nil
}

// RedisLimiter implements Limiter using an atomic Redis sorted-set sliding
// window script.
type RedisLimiter struct {
	client    *redis.Client
	keyPrefix string
}

var _ Limiter = (*RedisLimiter)(nil)

// NewRedisLimiter returns a Redis-backed sliding-window Limiter.
func NewRedisLimiter(client *redis.Client) *RedisLimiter {
	return &RedisLimiter{
		client:    client,
		keyPrefix: defaultRedisRateLimitPrefix,
	}
}

// Allow checks and records a request against the sliding window defined by
// limit and window for key.
func (r *RedisLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error) {
	if r == nil || r.client == nil {
		return false, 0, errors.New("ratelimit: redis client is required")
	}
	if err := validateAllowArgs(key, limit, window); err != nil {
		return false, 0, err
	}

	nowMS := time.Now().UnixMilli()
	windowMS := max(window.Milliseconds(), 1)
	member, err := uniqueMember(nowMS)
	if err != nil {
		return false, 0, err
	}

	res, err := slidingWindowScript.Run(
		ctx,
		r.client,
		[]string{r.keyPrefix + strings.TrimSpace(key)},
		windowMS,
		limit,
		member,
	).Int64Slice()
	if err != nil {
		return false, 0, fmt.Errorf("ratelimit: run sliding window script: %w", err)
	}
	if len(res) != 2 {
		return false, 0, fmt.Errorf("ratelimit: unexpected script result length %d", len(res))
	}

	if res[0] == 1 {
		return true, 0, nil
	}

	retryMS := max(res[1], 1)

	return false, time.Duration(retryMS) * time.Millisecond, nil
}

func uniqueMember(nowMS int64) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("ratelimit: generate member token: %w", err)
	}

	return fmt.Sprintf("%d:%s", nowMS, hex.EncodeToString(b[:])), nil
}

// RedisCache implements Cache using Redis string values with mandatory TTLs.
type RedisCache struct {
	client *redis.Client
}

var _ Cache = (*RedisCache)(nil)

// NewRedisCache returns a Redis-backed short-TTL Cache.
func NewRedisCache(client *redis.Client) *RedisCache {
	return &RedisCache{client: client}
}

// Get fetches key from Redis, returning found=false on cache miss.
func (c *RedisCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c == nil || c.client == nil {
		return nil, false, errors.New("ratelimit: redis client is required")
	}
	trimmedKey := strings.TrimSpace(key)
	if trimmedKey == "" {
		return nil, false, errors.New("ratelimit: cache key is required")
	}

	val, err := c.client.Get(ctx, trimmedKey).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("ratelimit: cache get %q: %w", trimmedKey, err)
	}

	return val, true, nil
}

// Set stores value under key with a positive expiration duration.
func (c *RedisCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if c == nil || c.client == nil {
		return errors.New("ratelimit: redis client is required")
	}
	trimmedKey := strings.TrimSpace(key)
	if trimmedKey == "" {
		return errors.New("ratelimit: cache key is required")
	}
	if ttl <= 0 {
		return errors.New("ratelimit: cache ttl must be positive")
	}

	if err := c.client.Set(ctx, trimmedKey, value, ttl).Err(); err != nil {
		return fmt.Errorf("ratelimit: cache set %q: %w", trimmedKey, err)
	}

	return nil
}

// Delete removes all non-empty keys from Redis.
func (c *RedisCache) Delete(ctx context.Context, keys ...string) error {
	if c == nil || c.client == nil {
		return errors.New("ratelimit: redis client is required")
	}

	filtered := make([]string, 0, len(keys))
	for _, key := range keys {
		if trimmed := strings.TrimSpace(key); trimmed != "" {
			filtered = append(filtered, trimmed)
		}
	}
	if len(filtered) == 0 {
		return nil
	}

	if err := c.client.Del(ctx, filtered...).Err(); err != nil {
		return fmt.Errorf("ratelimit: cache delete: %w", err)
	}

	return nil
}
