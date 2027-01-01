package ratelimit_test

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/firstaxel/monitoring/pkg/events"
	"github.com/firstaxel/monitoring/pkg/ratelimit"
)

func TestMemoryLimiterAllowDenyRetryAfterAndExpiry(t *testing.T) {
	ctx := t.Context()
	lim := ratelimit.NewMemoryLimiter()

	// Validation errors.
	if _, _, err := lim.Allow(ctx, "", 5, time.Second); err == nil {
		t.Fatal("expected error for empty key")
	}
	if _, _, err := lim.Allow(ctx, "k", 0, time.Second); err == nil {
		t.Fatal("expected error for non-positive limit")
	}
	if _, _, err := lim.Allow(ctx, "k", 5, 0); err == nil {
		t.Fatal("expected error for non-positive window")
	}

	window := 60 * time.Millisecond
	for i := range 3 {
		allowed, retryAfter, err := lim.Allow(ctx, "ip:1.2.3.4", 3, window)
		if err != nil || !allowed || retryAfter != 0 {
			t.Fatalf("request %d: expected allowed, got allowed=%v retryAfter=%v err=%v", i+1, allowed, retryAfter, err)
		}
	}

	allowed, retryAfter, err := lim.Allow(ctx, "ip:1.2.3.4", 3, window)
	if err != nil || allowed {
		t.Fatalf("request 4: expected denied, got allowed=%v err=%v", allowed, err)
	}
	if retryAfter <= 0 || retryAfter > window {
		t.Fatalf("expected 0 < retryAfter <= %v, got %v", window, retryAfter)
	}

	// Different key has independent bucket.
	otherAllowed, _, err := lim.Allow(ctx, "ip:5.6.7.8", 3, window)
	if err != nil || !otherAllowed {
		t.Fatalf("expected independent key allowed, got allowed=%v err=%v", otherAllowed, err)
	}

	// Wait for sliding window to expire.
	time.Sleep(window + 15*time.Millisecond)
	allowed, _, err = lim.Allow(ctx, "ip:1.2.3.4", 3, window)
	if err != nil || !allowed {
		t.Fatalf("expected request allowed after window expiry, got allowed=%v err=%v", allowed, err)
	}

	// Concurrent access must remain race-free and respect the cap.
	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		allowedHits int
	)
	for range 20 {
		wg.Go(func() {
			ok, _, allowErr := lim.Allow(ctx, "concurrent-key", 5, time.Second)
			if allowErr != nil {
				t.Errorf("concurrent Allow error: %v", allowErr)
				return
			}
			if ok {
				mu.Lock()
				allowedHits++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if allowedHits != 5 {
		t.Fatalf("expected exactly 5 allowed hits under concurrency, got %d", allowedHits)
	}
}

func TestMemoryCacheTTLExpiryAndCloneSafety(t *testing.T) {
	ctx := t.Context()
	cache := ratelimit.NewMemoryCache()

	orig := []byte("cached-payload")
	if err := cache.Set(ctx, "k1", orig, 50*time.Millisecond); err != nil {
		t.Fatalf("Set: %v", err)
	}

	// Mutating caller slice after Set must not mutate cached copy.
	orig[0] = 'X'

	got, found, err := cache.Get(ctx, "k1")
	if err != nil || !found {
		t.Fatalf("Get: found=%v err=%v", found, err)
	}
	if string(got) != "cached-payload" {
		t.Fatalf("expected defensive copy on Set, got %q", got)
	}

	// Mutating returned slice must not mutate cached copy.
	got[0] = 'Y'
	got2, found, err := cache.Get(ctx, "k1")
	if err != nil || !found || !bytes.Equal(got2, []byte("cached-payload")) {
		t.Fatalf("expected defensive copy on Get, got %q found=%v err=%v", got2, found, err)
	}

	// Wait for TTL expiry.
	time.Sleep(65 * time.Millisecond)
	if _, found, err := cache.Get(ctx, "k1"); err != nil || found {
		t.Fatalf("expected cache miss after TTL expiry, found=%v err=%v", found, err)
	}
}

func TestSubscribeInvalidations(t *testing.T) {
	ctx := t.Context()
	bus := events.NewMemoryBus(16)
	cache := ratelimit.NewMemoryCache()

	if err := ratelimit.SubscribeInvalidations(ctx, bus, "cache_evictor", cache); err != nil {
		t.Fatalf("SubscribeInvalidations: %v", err)
	}

	apiKeyHash := "abcdef0123456789"
	orgID := "11111111-1111-4111-8111-111111111111"
	userID := "22222222-2222-4222-8222-222222222222"
	sessionID := "session-xyz-999"

	entries := map[string]string{
		ratelimit.APIKeyCacheKey(apiKeyHash):        `{"ok":1}`,
		ratelimit.MembershipCacheKey(orgID, userID): `{"ok":1}`,
		ratelimit.QuotaCacheKey(orgID):              `{"ok":1}`,
		sessionID:                                   `{"ok":1}`,
		"unrelated:key":                             `{"ok":1}`,
	}
	for k, v := range entries {
		if err := cache.Set(ctx, k, []byte(v), time.Minute); err != nil {
			t.Fatalf("seed cache %q: %v", k, err)
		}
	}

	invalidations := []events.AuthInvalidatedEvent{
		{Kind: "api_key", Key: apiKeyHash},
		{Kind: "membership", OrgID: orgID, UserID: userID},
		{Kind: "quota", OrgID: orgID},
		{Kind: "session", Key: sessionID},
	}

	for _, ev := range invalidations {
		env, err := events.NewEnvelope(ctx, ev.OrgID)
		if err != nil {
			t.Fatalf("NewEnvelope: %v", err)
		}
		ev.Envelope = env
		msg, err := events.MarshalMessage(ctx, events.SubjectAuthInvalidated, env, ev)
		if err != nil {
			t.Fatalf("MarshalMessage: %v", err)
		}
		if err := bus.Publish(ctx, events.SubjectAuthInvalidated, msg); err != nil {
			t.Fatalf("Publish %s: %v", ev.Kind, err)
		}
	}

	if err := bus.Close(); err != nil {
		t.Fatalf("bus.Close: %v", err)
	}

	for _, evicted := range []string{
		ratelimit.APIKeyCacheKey(apiKeyHash),
		ratelimit.MembershipCacheKey(orgID, userID),
		ratelimit.QuotaCacheKey(orgID),
		sessionID,
	} {
		if _, found, err := cache.Get(ctx, evicted); err != nil || found {
			t.Errorf("expected key %q to be evicted, found=%v err=%v", evicted, found, err)
		}
	}

	if _, found, err := cache.Get(ctx, "unrelated:key"); err != nil || !found {
		t.Fatalf("expected unrelated key preserved, found=%v err=%v", found, err)
	}

	// Ensure canceled context is surfaced cleanly.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, found, err := cache.Get(canceledCtx, "unrelated:key"); err == nil || found {
		t.Fatalf("expected context error on canceled Get, found=%v err=%v", found, err)
	}
}
