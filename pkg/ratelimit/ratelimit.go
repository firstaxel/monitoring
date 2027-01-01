// Package ratelimit provides sliding-window rate limiting and short-TTL caching
// backed by Redis or an in-memory fallback, plus event-driven cache
// invalidation helpers.
package ratelimit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/events"
)

// Default cache TTLs and key prefixes for auth, membership, and quota lookups.
const (
	DefaultAPIKeyCacheTTL     = 60 * time.Second
	DefaultMembershipCacheTTL = 30 * time.Second
	DefaultQuotaCacheTTL      = 30 * time.Second

	APIKeyCachePrefix     = "api_key:"
	MembershipCachePrefix = "membership:"
	QuotaCachePrefix      = "quota:"
)

// Limiter enforces sliding-window request limits keyed by caller identity,
// API key hash, organization ID, or peer address.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error)
}

// Cache stores short-TTL serialized lookup entries such as hashed API key
// records, organization memberships, and plan quotas.
type Cache interface {
	Get(ctx context.Context, key string) ([]byte, bool, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	Delete(ctx context.Context, keys ...string) error
}

// APIKeyCacheKey returns the cache key for a SHA-256 hashed API key.
// Never pass a plaintext API key to this helper.
func APIKeyCacheKey(keyHash string) string {
	trimmed := strings.TrimSpace(keyHash)
	if strings.HasPrefix(trimmed, APIKeyCachePrefix) {
		return trimmed
	}

	return APIKeyCachePrefix + trimmed
}

// MembershipCacheKey returns the cache key for an organization membership entry.
func MembershipCacheKey(orgID, userID string) string {
	return MembershipCachePrefix + strings.TrimSpace(orgID) + ":" + strings.TrimSpace(userID)
}

// QuotaCacheKey returns the cache key for an organization's cached plan quota.
func QuotaCacheKey(orgID string) string {
	return QuotaCachePrefix + strings.TrimSpace(orgID)
}

// SubscribeInvalidations subscribes consumer on bus to
// events.SubjectAuthInvalidated and evicts the referenced entries from cache.
func SubscribeInvalidations(ctx context.Context, bus events.Bus, consumer string, cache Cache) error {
	if bus == nil {
		return errors.New("ratelimit: event bus is required")
	}
	if cache == nil {
		return errors.New("ratelimit: cache is required")
	}

	return bus.Subscribe(ctx, events.StreamAgentEvents, consumer, events.SubjectAuthInvalidated, func(msgCtx context.Context, msg events.Message) error {
		var ev events.AuthInvalidatedEvent
		if err := json.Unmarshal(msg.Data, &ev); err != nil {
			slog.WarnContext(msgCtx, "failed to decode auth invalidation event",
				slog.String("event_id", msg.ID),
				slog.Any("error", err),
			)
			return fmt.Errorf("ratelimit: decode auth invalidation event: %w", err)
		}

		keys := invalidationCacheKeys(ev)
		if len(keys) == 0 {
			return nil
		}

		if err := cache.Delete(msgCtx, keys...); err != nil {
			return fmt.Errorf("ratelimit: invalidate cache keys: %w", err)
		}

		return nil
	})
}

func invalidationCacheKeys(ev events.AuthInvalidatedEvent) []string {
	switch strings.ToLower(strings.TrimSpace(ev.Kind)) {
	case "api_key":
		if strings.TrimSpace(ev.Key) == "" {
			return nil
		}
		return []string{APIKeyCacheKey(ev.Key)}
	case "membership":
		if strings.TrimSpace(ev.OrgID) == "" || strings.TrimSpace(ev.UserID) == "" {
			return nil
		}
		return []string{MembershipCacheKey(ev.OrgID, ev.UserID)}
	case "quota":
		if strings.TrimSpace(ev.OrgID) == "" {
			return nil
		}
		return []string{QuotaCacheKey(ev.OrgID)}
	default:
		if strings.TrimSpace(ev.Key) == "" {
			return nil
		}
		return []string{strings.TrimSpace(ev.Key)}
	}
}

func validateAllowArgs(key string, limit int, window time.Duration) error {
	if strings.TrimSpace(key) == "" {
		return errors.New("ratelimit: key is required")
	}
	if limit <= 0 {
		return errors.New("ratelimit: limit must be positive")
	}
	if window <= 0 {
		return errors.New("ratelimit: window must be positive")
	}

	return nil
}
