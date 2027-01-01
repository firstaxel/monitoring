package middleware

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
)

// HTTP headers used for HMAC-SHA256 authenticated internal service-to-service
// and gateway-to-domain RPC calls.
const (
	HeaderInternalPrincipal = "X-Internal-Principal"
	HeaderInternalTimestamp = "X-Internal-Timestamp"
	HeaderInternalSignature = "X-Internal-Signature"
	HeaderInternalService   = "X-Internal-Service"

	// DefaultInternalAuthMaxSkew bounds accepted timestamp drift for internal
	// HMAC-signed requests to limit replay windows.
	DefaultInternalAuthMaxSkew = 30 * time.Second

	internalAuthVersion      = "v1"
	localInternalServiceName = "local"
)

type internalServiceContextKey struct{}

// WithInternalService returns a child context carrying the verified calling
// internal service name.
func WithInternalService(ctx context.Context, serviceName string) context.Context {
	return context.WithValue(ctx, internalServiceContextKey{}, strings.TrimSpace(serviceName))
}

// InternalServiceFromContext returns the verified internal caller service name
// attached to ctx by InternalAuthInterceptor or WithInternalService.
func InternalServiceFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}

	serviceName, ok := ctx.Value(internalServiceContextKey{}).(string)
	if !ok || strings.TrimSpace(serviceName) == "" {
		return "", false
	}

	return serviceName, true
}

// SignInternalPrincipal produces HMAC-SHA256 signed headers binding the
// caller service identity, Connect-Go procedure path, timestamp, and serialized
// Principal.
func SignInternalPrincipal(secret, serviceName, procedure string, p Principal, now time.Time) (http.Header, error) {
	payload, err := json.Marshal(clonePrincipal(p))
	if err != nil {
		return nil, fmt.Errorf("middleware: marshal internal principal: %w", err)
	}

	principalB64 := base64.RawURLEncoding.EncodeToString(payload)

	return signInternalHeaders(secret, serviceName, procedure, principalB64, now)
}

// SignInternalService produces HMAC-SHA256 signed headers authenticating an
// internal service caller without forwarding an end-user Principal.
func SignInternalService(secret, serviceName, procedure string, now time.Time) (http.Header, error) {
	return signInternalHeaders(secret, serviceName, procedure, "", now)
}

func signInternalHeaders(secret, serviceName, procedure, principalB64 string, now time.Time) (http.Header, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("middleware: internal auth secret is required")
	}

	svc, err := validateCanonicalField("service name", serviceName)
	if err != nil {
		return nil, err
	}

	proc, err := validateCanonicalField("procedure", procedure)
	if err != nil {
		return nil, err
	}

	tsStr := strconv.FormatInt(now.UTC().Unix(), 10)
	sig := computeInternalSignature(secret, tsStr, proc, svc, principalB64)

	headers := make(http.Header, 4)
	headers.Set(HeaderInternalService, svc)
	headers.Set(HeaderInternalTimestamp, tsStr)
	headers.Set(HeaderInternalSignature, hex.EncodeToString(sig))
	if principalB64 != "" {
		headers.Set(HeaderInternalPrincipal, principalB64)
	}

	return headers, nil
}

// VerifyInternalHeaders verifies HMAC-SHA256 internal auth headers bound to
// procedure within maxSkew of now. When maxSkew is non-positive,
// DefaultInternalAuthMaxSkew (30s) is used.
func VerifyInternalHeaders(
	secret string,
	procedure string,
	header http.Header,
	now time.Time,
	maxSkew time.Duration,
) (principal Principal, hasPrincipal bool, serviceCaller string, err error) {
	if strings.TrimSpace(secret) == "" {
		return Principal{}, false, "", errors.New("middleware: internal auth secret is required")
	}

	proc, err := validateCanonicalField("procedure", procedure)
	if err != nil {
		return Principal{}, false, "", err
	}

	if header == nil {
		return Principal{}, false, "", errors.New("middleware: missing internal auth headers")
	}

	if maxSkew <= 0 {
		maxSkew = DefaultInternalAuthMaxSkew
	}

	serviceCaller, err = singleHeaderValue(header, HeaderInternalService, true)
	if err != nil {
		return Principal{}, false, "", err
	}
	serviceCaller, err = validateCanonicalField("internal service header", serviceCaller)
	if err != nil {
		return Principal{}, false, "", err
	}

	tsStr, err := singleHeaderValue(header, HeaderInternalTimestamp, true)
	if err != nil {
		return Principal{}, false, "", err
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return Principal{}, false, "", errors.New("middleware: invalid internal timestamp header")
	}

	if err := checkTimestampSkew(ts, now.UTC().Unix(), maxSkew); err != nil {
		return Principal{}, false, "", err
	}

	sigHex, err := singleHeaderValue(header, HeaderInternalSignature, true)
	if err != nil {
		return Principal{}, false, "", err
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != sha256.Size {
		return Principal{}, false, "", errors.New("middleware: invalid internal signature header")
	}

	principalB64, err := singleHeaderValue(header, HeaderInternalPrincipal, false)
	if err != nil {
		return Principal{}, false, "", err
	}
	if strings.ContainsAny(principalB64, "\r\n") {
		return Principal{}, false, "", errors.New("middleware: invalid internal principal header")
	}

	expected := computeInternalSignature(secret, tsStr, proc, serviceCaller, principalB64)
	if !hmac.Equal(sigBytes, expected) {
		return Principal{}, false, "", errors.New("middleware: internal signature verification failed")
	}

	if principalB64 == "" {
		return Principal{}, false, serviceCaller, nil
	}

	rawPrincipal, err := base64.RawURLEncoding.DecodeString(principalB64)
	if err != nil {
		return Principal{}, false, "", errors.New("middleware: invalid internal principal encoding")
	}

	if err := json.Unmarshal(rawPrincipal, &principal); err != nil {
		return Principal{}, false, "", errors.New("middleware: invalid internal principal payload")
	}

	return clonePrincipal(principal), true, serviceCaller, nil
}

// InternalAuthOption customizes InternalAuthInterceptor behavior.
type InternalAuthOption func(*internalAuthInterceptor)

// WithInternalOnlyProcedures marks exact Connect-Go procedures as requiring a
// verified internal service caller (typically blocked from external callers at
// the gateway).
func WithInternalOnlyProcedures(procedures ...string) InternalAuthOption {
	return func(a *internalAuthInterceptor) {
		for _, proc := range procedures {
			if trimmed := strings.TrimSpace(proc); trimmed != "" {
				a.internalOnly[trimmed] = struct{}{}
			}
		}
	}
}

// WithPublicProcedures marks exact Connect-Go procedures that may be forwarded
// by a verified internal caller (such as the gateway) without an end-user
// Principal.
func WithPublicProcedures(procedures ...string) InternalAuthOption {
	return func(a *internalAuthInterceptor) {
		for _, proc := range procedures {
			if trimmed := strings.TrimSpace(proc); trimmed != "" {
				a.public[trimmed] = struct{}{}
			}
		}
	}
}

// WithInternalProcedureCallers restricts exact Connect-Go procedures to the
// specified verified X-Internal-Service caller names in AuthModeEnforced.
// An empty slice for a configured procedure denies all callers.
func WithInternalProcedureCallers(allowed map[string][]string) InternalAuthOption {
	return func(a *internalAuthInterceptor) {
		for proc, callers := range allowed {
			trimmedProc := strings.TrimSpace(proc)
			if trimmedProc == "" {
				continue
			}

			set := make(map[string]struct{}, len(callers))
			for _, caller := range callers {
				if trimmedCaller := strings.TrimSpace(caller); trimmedCaller != "" {
					set[trimmedCaller] = struct{}{}
				}
			}

			a.procedureCallers[trimmedProc] = set
		}
	}
}

// WithInternalAuthMaxSkew overrides the allowed clock skew for timestamp checks.
func WithInternalAuthMaxSkew(maxSkew time.Duration) InternalAuthOption {
	return func(a *internalAuthInterceptor) {
		if maxSkew > 0 {
			a.maxSkew = maxSkew
		}
	}
}

// WithInternalAuthClock overrides the clock used for timestamp verification.
func WithInternalAuthClock(now func() time.Time) InternalAuthOption {
	return func(a *internalAuthInterceptor) {
		if now != nil {
			a.now = now
		}
	}
}

type internalAuthInterceptor struct {
	secret           string
	mode             AuthMode
	defaultTenantID  string
	maxSkew          time.Duration
	now              func() time.Time
	internalOnly     map[string]struct{}
	public           map[string]struct{}
	procedureCallers map[string]map[string]struct{}
}

// InternalAuthInterceptor returns a Connect-Go interceptor verifying HMAC-SHA256
// internal headers on both unary and streaming handler RPCs.
//
// In AuthModeDisabled, a synthetic OWNER Principal scoped to defaultTenantID
// and internal service name "local" are injected for local development.
// In AuthModeEnforced, an empty secret fails closed with CodeInternal, and every
// request—including public auth RPCs—must carry a valid internal HMAC signature.
func InternalAuthInterceptor(secret string, mode AuthMode, defaultTenantID string, opts ...InternalAuthOption) connect.Interceptor {
	if mode != AuthModeDisabled {
		mode = AuthModeEnforced
	}

	a := &internalAuthInterceptor{
		secret:           secret,
		mode:             mode,
		defaultTenantID:  strings.TrimSpace(defaultTenantID),
		maxSkew:          DefaultInternalAuthMaxSkew,
		now:              time.Now,
		internalOnly:     make(map[string]struct{}),
		public:           make(map[string]struct{}),
		procedureCallers: make(map[string]map[string]struct{}),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}

	return a
}

func (a *internalAuthInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		authedCtx, err := a.verify(ctx, req.Spec().Procedure, req.Header())
		if err != nil {
			return nil, err
		}

		return next(authedCtx, req)
	}
}

func (*internalAuthInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (a *internalAuthInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		authedCtx, err := a.verify(ctx, conn.Spec().Procedure, conn.RequestHeader())
		if err != nil {
			return err
		}

		return next(authedCtx, conn)
	}
}

func (a *internalAuthInterceptor) verify(
	ctx context.Context,
	procedure string,
	header http.Header,
) (context.Context, error) {
	if a.mode == AuthModeDisabled {
		ctx = WithInternalService(ctx, localInternalServiceName)

		return WithPrincipal(ctx, Principal{
			OrgID:      a.defaultTenantID,
			Role:       RoleOwner,
			AuthMethod: AuthMethodDisabled,
		}), nil
	}

	if strings.TrimSpace(a.secret) == "" {
		slog.ErrorContext(ctx, "internal auth interceptor misconfigured: secret is empty",
			slog.String("procedure", procedure),
		)

		return nil, connect.NewError(connect.CodeInternal, errors.New("internal authentication is unavailable"))
	}

	principal, hasPrincipal, serviceCaller, err := VerifyInternalHeaders(a.secret, procedure, header, a.now(), a.maxSkew)
	if err != nil {
		slog.WarnContext(ctx, "internal authentication rejected",
			slog.String("procedure", procedure),
			slog.String("reason", err.Error()),
		)

		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid internal authentication"))
	}

	ctx = WithInternalService(ctx, serviceCaller)
	if hasPrincipal {
		ctx = WithPrincipal(ctx, principal)
	}

	if allowedCallers, ok := a.procedureCallers[procedure]; ok {
		if _, allowed := allowedCallers[serviceCaller]; !allowed {
			slog.WarnContext(ctx, "internal caller denied for procedure",
				slog.String("procedure", procedure),
				slog.String("caller", serviceCaller),
			)

			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("caller is not authorized for this procedure"))
		}
	}

	if _, ok := a.internalOnly[procedure]; ok {
		if strings.TrimSpace(serviceCaller) == "" {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("internal service identity is required"))
		}

		return ctx, nil
	}

	if _, ok := a.public[procedure]; ok {
		return ctx, nil
	}

	if !hasPrincipal {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("internal principal is required"))
	}

	return ctx, nil
}

type internalServiceClientInterceptor struct {
	secret      string
	serviceName string
	now         func() time.Time
}

// InternalServiceClientInterceptor returns a Connect-Go client interceptor that
// signs outbound internal RPCs with HMAC-SHA256 headers, forwarding
// PrincipalFromContext(ctx) when present or signing as service-only otherwise.
// When secret is empty, requests pass through unsigned for AuthModeDisabled
// local development.
func InternalServiceClientInterceptor(secret, serviceName string) connect.Interceptor {
	return &internalServiceClientInterceptor{
		secret:      secret,
		serviceName: strings.TrimSpace(serviceName),
		now:         time.Now,
	}
}

func (c *internalServiceClientInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := c.signRequestHeaders(ctx, req.Spec().Procedure, req.Header()); err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}

		return next(ctx, req)
	}
}

func (c *internalServiceClientInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return func(ctx context.Context, spec connect.Spec) connect.StreamingClientConn {
		conn := next(ctx, spec)
		if conn == nil {
			return nil
		}

		if err := c.signRequestHeaders(ctx, spec.Procedure, conn.RequestHeader()); err != nil {
			return &failingStreamingClientConn{
				StreamingClientConn: conn,
				err:                 connect.NewError(connect.CodeInternal, err),
			}
		}

		return conn
	}
}

func (*internalServiceClientInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

func (c *internalServiceClientInterceptor) signRequestHeaders(ctx context.Context, procedure string, dst http.Header) error {
	if strings.TrimSpace(c.secret) == "" {
		return nil
	}

	var (
		signed http.Header
		err    error
	)

	if principal, ok := PrincipalFromContext(ctx); ok {
		signed, err = SignInternalPrincipal(c.secret, c.serviceName, procedure, principal, c.now())
	} else {
		signed, err = SignInternalService(c.secret, c.serviceName, procedure, c.now())
	}
	if err != nil {
		return err
	}

	dst.Del(HeaderInternalPrincipal)
	dst.Del(HeaderInternalTimestamp)
	dst.Del(HeaderInternalSignature)
	dst.Del(HeaderInternalService)

	for key, vals := range signed {
		for _, v := range vals {
			dst.Add(key, v)
		}
	}

	return nil
}

type failingStreamingClientConn struct {
	connect.StreamingClientConn
	err error
}

func (c *failingStreamingClientConn) Send(any) error {
	return c.err
}

func (c *failingStreamingClientConn) CloseRequest() error {
	return c.err
}

func computeInternalSignature(secret, timestamp, procedure, serviceName, principalB64 string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(internalAuthVersion))
	mac.Write([]byte("\n"))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("\n"))
	mac.Write([]byte(procedure))
	mac.Write([]byte("\n"))
	mac.Write([]byte(serviceName))
	mac.Write([]byte("\n"))
	mac.Write([]byte(principalB64))

	return mac.Sum(nil)
}

func validateCanonicalField(label, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || trimmed != value {
		return "", fmt.Errorf("middleware: %s is required and must not have surrounding whitespace", label)
	}
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("middleware: %s must not contain newlines", label)
	}

	return value, nil
}

func singleHeaderValue(header http.Header, name string, required bool) (string, error) {
	values := header.Values(name)
	if len(values) == 0 {
		if required {
			return "", fmt.Errorf("middleware: missing %s header", name)
		}

		return "", nil
	}
	if len(values) > 1 {
		return "", fmt.Errorf("middleware: duplicate %s header", name)
	}

	value := values[0]
	if value == "" && required {
		return "", fmt.Errorf("middleware: empty %s header", name)
	}

	return value, nil
}

func checkTimestampSkew(ts, nowUnix int64, maxSkew time.Duration) error {
	if ts <= 0 {
		return errors.New("middleware: internal timestamp must be positive")
	}

	maxSkewSec := int64(math.Ceil(maxSkew.Seconds()))
	if maxSkewSec < 0 {
		maxSkewSec = 0
	}

	if ts > nowUnix {
		if ts-nowUnix > maxSkewSec {
			return errors.New("middleware: internal timestamp is too far in the future")
		}

		return nil
	}

	if nowUnix-ts > maxSkewSec {
		return errors.New("middleware: internal timestamp has expired")
	}

	return nil
}
