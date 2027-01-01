package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/firstaxel/monitoring/pkg/ratelimit"
)

const (
	defaultAuthRateLimit       = 600
	defaultAuthRateWindow      = time.Minute
	defaultAnonymousRateLimit  = 60
	defaultAnonymousRateWindow = time.Minute
	headerRetryAfter           = "Retry-After"
	claimAPIKeyID              = "api_key_id"
)

type rateLimitRule struct {
	limit  int
	window time.Duration
}

// RateLimitKeyFunc derives the rate-limit bucket key for an incoming RPC.
type RateLimitKeyFunc func(ctx context.Context, procedure string, header http.Header, peerAddr string) string

// RateLimitOption customizes RateLimitInterceptor behavior.
type RateLimitOption func(*rateLimitInterceptor)

// WithRateLimit sets the default sliding-window limit and window for
// authenticated callers.
func WithRateLimit(limit int, window time.Duration) RateLimitOption {
	return func(r *rateLimitInterceptor) {
		if limit > 0 && window > 0 {
			r.authRule = rateLimitRule{limit: limit, window: window}
		}
	}
}

// WithAnonymousRateLimit sets the sliding-window limit and window for
// unauthenticated callers.
func WithAnonymousRateLimit(limit int, window time.Duration) RateLimitOption {
	return func(r *rateLimitInterceptor) {
		if limit > 0 && window > 0 {
			r.anonRule = rateLimitRule{limit: limit, window: window}
		}
	}
}

// WithProcedureRateLimit sets an exact per-procedure sliding-window override.
func WithProcedureRateLimit(procedure string, limit int, window time.Duration) RateLimitOption {
	return func(r *rateLimitInterceptor) {
		key := strings.TrimSpace(procedure)
		if key == "" || limit <= 0 || window <= 0 {
			return
		}
		r.procedureRules[key] = rateLimitRule{limit: limit, window: window}
	}
}

// WithFailOpen controls whether limiter backend errors allow requests through
// (default true, preventing cache outages from blocking audit logs or rollbacks)
// or fail with CodeUnavailable.
func WithFailOpen(failOpen bool) RateLimitOption {
	return func(r *rateLimitInterceptor) {
		r.failOpen = failOpen
	}
}

// WithRateLimitKeyFunc overrides the default principal/IP key derivation.
func WithRateLimitKeyFunc(fn RateLimitKeyFunc) RateLimitOption {
	return func(r *rateLimitInterceptor) {
		if fn != nil {
			r.keyFunc = fn
		}
	}
}

type rateLimitInterceptor struct {
	limiter        ratelimit.Limiter
	authRule       rateLimitRule
	anonRule       rateLimitRule
	procedureRules map[string]rateLimitRule
	failOpen       bool
	keyFunc        RateLimitKeyFunc
}

// RateLimitInterceptor returns a Connect-Go interceptor enforcing sliding-window
// rate limits on unary and streaming handler RPCs. Exceeded limits are rejected
// with connect.CodeResourceExhausted and a Retry-After header in error metadata.
func RateLimitInterceptor(limiter ratelimit.Limiter, opts ...RateLimitOption) connect.Interceptor {
	r := &rateLimitInterceptor{
		limiter:        limiter,
		authRule:       rateLimitRule{limit: defaultAuthRateLimit, window: defaultAuthRateWindow},
		anonRule:       rateLimitRule{limit: defaultAnonymousRateLimit, window: defaultAnonymousRateWindow},
		procedureRules: make(map[string]rateLimitRule),
		failOpen:       true,
		keyFunc:        defaultRateLimitKey,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}

	return r
}

func (r *rateLimitInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := r.check(ctx, req.Spec().Procedure, req.Header(), req.Peer().Addr); err != nil {
			return nil, err
		}

		return next(ctx, req)
	}
}

func (*rateLimitInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (r *rateLimitInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := r.check(ctx, conn.Spec().Procedure, conn.RequestHeader(), conn.Peer().Addr); err != nil {
			return err
		}

		return next(ctx, conn)
	}
}

func (r *rateLimitInterceptor) check(
	ctx context.Context,
	procedure string,
	header http.Header,
	peerAddr string,
) error {
	if r.limiter == nil {
		return nil
	}

	_, isAuthed := PrincipalFromContext(ctx)
	rule, hasProcRule := r.procedureRules[procedure]
	if !hasProcRule {
		if isAuthed {
			rule = r.authRule
		} else {
			rule = r.anonRule
		}
	}

	key := strings.TrimSpace(r.keyFunc(ctx, procedure, header, peerAddr))
	if key == "" {
		key = "anonymous"
	}
	if hasProcRule {
		key = "proc:" + procedure + ":" + key
	}

	allowed, retryAfter, err := r.limiter.Allow(ctx, key, rule.limit, rule.window)
	if err != nil {
		slog.ErrorContext(ctx, "rate limiter check failed",
			slog.String("procedure", procedure),
			slog.String("rate_limit_key", key),
			slog.Bool("fail_open", r.failOpen),
			slog.Any("error", err),
		)
		if r.failOpen {
			return nil
		}

		return connect.NewError(connect.CodeUnavailable, fmt.Errorf("rate limit check unavailable: %w", err))
	}

	if allowed {
		return nil
	}

	retrySeconds := max(int(math.Ceil(retryAfter.Seconds())), 1)

	slog.WarnContext(ctx, "rate limit exceeded",
		slog.String("procedure", procedure),
		slog.String("rate_limit_key", key),
		slog.Int("limit", rule.limit),
		slog.Duration("window", rule.window),
		slog.Int("retry_after_seconds", retrySeconds),
	)

	connectErr := connect.NewError(
		connect.CodeResourceExhausted,
		fmt.Errorf("rate limit exceeded; retry after %ds", retrySeconds),
	)
	connectErr.Meta().Set(headerRetryAfter, strconv.Itoa(retrySeconds))

	return connectErr
}

func defaultRateLimitKey(ctx context.Context, _ string, header http.Header, peerAddr string) string {
	if principal, ok := PrincipalFromContext(ctx); ok {
		if principal.AuthMethod == AuthMethodAPIKey {
			if id := strings.TrimSpace(principal.Claims[claimAPIKeyID]); id != "" {
				return "api_key_id:" + id
			}
			if token, hasToken := extractBearerToken(header); hasToken {
				sum := sha256.Sum256([]byte(token))
				return "api_key:" + hex.EncodeToString(sum[:])
			}
		}

		if orgID := strings.TrimSpace(principal.OrgID); orgID != "" {
			return "org:" + orgID
		}
		if userID := strings.TrimSpace(principal.UserID); userID != "" {
			return "user:" + userID
		}
	}

	return "ip:" + extractPeerIP(peerAddr)
}

func extractPeerIP(peerAddr string) string {
	trimmed := strings.TrimSpace(peerAddr)
	if trimmed == "" {
		return "anonymous"
	}

	if host, _, err := net.SplitHostPort(trimmed); err == nil && strings.TrimSpace(host) != "" {
		return strings.TrimSpace(host)
	}

	return trimmed
}
