package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/netutil"
	"github.com/firstaxel/monitoring/pkg/policy"
	"github.com/firstaxel/monitoring/pkg/retry"
)

const (
	restAdapterName      = "rest"
	defaultRESTTimeout   = 30 * time.Second
	defaultAuthHeader    = "Authorization"
	maxRESTResponseBytes = int64(10 << 20) // 10 MiB
	maxRESTRedirects     = 10
	maxErrorBodySnippet  = 256
	maxRetryAfterSeconds = int64(math.MaxInt64 / time.Second)
)

// REST is a connector adapter that snapshots HTTP/REST resources via GET and
// rolls back mutating calls using configured route mappings.
type REST struct {
	routes         []policy.RESTAdapterConfig
	client         *http.Client
	secretResolver SecretResolver
	disableEnvAuth bool
}

var (
	_ ConnectorAdapter = (*REST)(nil)
	_ Describer        = (*REST)(nil)
	_ Toggleable       = (*REST)(nil)
)

type restSnapshot struct {
	ToolName    string          `json:"tool_name"`
	Method      string          `json:"method"`
	URL         string          `json:"url"`
	Existed     bool            `json:"existed"`
	StatusCode  int             `json:"status_code,omitempty"`
	ContentType string          `json:"content_type,omitempty"`
	Body        json.RawMessage `json:"body,omitempty"`
	BodyRaw     string          `json:"body_raw,omitempty"`
	ExtractedID string          `json:"extracted_id,omitempty"`
	ResourceURL string          `json:"resource_url,omitempty"`
}

type restInversePlan struct {
	Adapter     string          `json:"adapter"`
	ToolName    string          `json:"tool_name"`
	Method      string          `json:"method"`
	URL         string          `json:"url"`
	AuthHeader  string          `json:"auth_header,omitempty"`
	AuthEnv     string          `json:"auth_env,omitempty"`
	ContentType string          `json:"content_type,omitempty"`
	Body        json.RawMessage `json:"body,omitempty"`
	BodyRaw     string          `json:"body_raw,omitempty"`
}

type restResponse struct {
	statusCode  int
	contentType string
	body        []byte
}

type httpStatusError struct {
	method     string
	statusCode int
	body       string
}

func (e *httpStatusError) Error() string {
	if e.body == "" {
		return fmt.Sprintf("rest adapter: %s returned HTTP %d", e.method, e.statusCode)
	}
	return fmt.Sprintf("rest adapter: %s returned HTTP %d: %s", e.method, e.statusCode, e.body)
}

type transportError struct {
	err       error
	retryable bool
}

func (e *transportError) Error() string {
	return e.err.Error()
}

func (e *transportError) Unwrap() error {
	return e.err
}

// NewREST constructs a REST adapter from configured routes and an optional HTTP
// client. If client is nil, a default client with a 30-second timeout is used.
func NewREST(routes []policy.RESTAdapterConfig, client *http.Client) *REST {
	if client == nil {
		client = &http.Client{Timeout: defaultRESTTimeout}
	}

	return &REST{
		routes: slices.Clone(routes),
		client: client,
	}
}

func (r *REST) clone() *REST {
	if r == nil {
		return NewREST(nil, nil)
	}

	return &REST{
		routes:         slices.Clone(r.routes),
		client:         r.client,
		secretResolver: r.secretResolver,
		disableEnvAuth: r.disableEnvAuth,
	}
}

// WithRoutes returns a REST adapter sharing r's HTTP client, secret resolver,
// and env-auth setting (or defaults when r is nil) with updated route mappings.
func (r *REST) WithRoutes(routes []policy.RESTAdapterConfig) *REST {
	out := r.clone()
	out.routes = slices.Clone(routes)

	return out
}

// WithSecretResolver returns a REST adapter copy configured to resolve
// per-organization connector credentials via resolver.
func (r *REST) WithSecretResolver(resolver SecretResolver) *REST {
	out := r.clone()
	out.secretResolver = resolver

	return out
}

// WithDisableEnvAuth returns a REST adapter copy controlling whether
// os.Getenv(AuthEnv) lookups are forbidden. Enable this in multi-tenant server
// mode so credentials are resolved exclusively through SecretResolver.
func (r *REST) WithDisableEnvAuth(disabled bool) *REST {
	out := r.clone()
	out.disableEnvAuth = disabled

	return out
}

// Name returns the adapter identifier.
func (*REST) Name() string {
	return restAdapterName
}

// Description returns a human-readable summary of the adapter.
func (*REST) Description() string {
	return "Snapshots and rolls back HTTP/REST resources via configured tool route mappings"
}

// Enabled reports whether at least one REST route is configured.
func (r *REST) Enabled() bool {
	return r != nil && len(r.routes) > 0
}

// CanHandle reports whether toolName matches a configured REST route.
func (r *REST) CanHandle(toolName string, _ json.RawMessage) bool {
	_, ok := r.findRoute(toolName)
	return ok
}

// CaptureBeforeState snapshots the target REST resource prior to tool
// execution. PUT, PATCH, and DELETE routes fetch the current resource via GET;
// POST routes record target metadata without a pre-GET.
func (r *REST) CaptureBeforeState(ctx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	route, ok := r.findRoute(toolName)
	if !ok {
		return nil, fmt.Errorf("rest adapter: no route configured for tool %q", toolName)
	}

	argMap, err := decodeJSONObject(args)
	if err != nil {
		return nil, fmt.Errorf("rest adapter: decode tool arguments: %w", err)
	}

	targetURL, err := buildRouteURL(route.BaseURL, route.PathTemplate, argMap)
	if err != nil {
		return nil, err
	}

	authHeader, authValue, err := r.resolveRESTAuth(ctx, route.AuthHeader, route.AuthEnv)
	if err != nil {
		return nil, err
	}

	method := normalizeHTTPMethod(route.Method)
	snap := restSnapshot{
		ToolName: toolName,
		Method:   method,
		URL:      targetURL,
	}

	switch method {
	case http.MethodPost:
		snap.Existed = false
		return marshalRESTSnapshot(snap)

	case http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet:
		resp, err := r.doGET(ctx, targetURL, authHeader, authValue)
		if err != nil {
			return nil, fmt.Errorf("rest adapter: capture before state for %q: %w", toolName, err)
		}
		applyResponseToSnapshot(&snap, resp)
		return marshalRESTSnapshot(snap)

	default:
		return nil, fmt.Errorf("rest adapter: unsupported route HTTP method %q", route.Method)
	}
}

// CaptureAfterState records post-execution state for a REST tool call. For POST
// routes it extracts the created resource ID via ResponseIDPath and attempts to
// snapshot the created resource; for PUT, PATCH, and DELETE routes it re-fetches
// the target resource via GET.
func (r *REST) CaptureAfterState(ctx context.Context, toolName string, args json.RawMessage, toolResult json.RawMessage) (json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	route, ok := r.findRoute(toolName)
	if !ok {
		return nil, fmt.Errorf("rest adapter: no route configured for tool %q", toolName)
	}

	argMap, err := decodeJSONObject(args)
	if err != nil {
		return nil, fmt.Errorf("rest adapter: decode tool arguments: %w", err)
	}

	targetURL, err := buildRouteURL(route.BaseURL, route.PathTemplate, argMap)
	if err != nil {
		return nil, err
	}

	authHeader, authValue, err := r.resolveRESTAuth(ctx, route.AuthHeader, route.AuthEnv)
	if err != nil {
		return nil, err
	}

	method := normalizeHTTPMethod(route.Method)
	snap := restSnapshot{
		ToolName: toolName,
		Method:   method,
		URL:      targetURL,
	}

	switch method {
	case http.MethodPost:
		idPath := strings.TrimSpace(route.ResponseIDPath)
		if idPath != "" {
			if id, found := extractJSONDotPath(toolResult, idPath); found {
				snap.ExtractedID = id
				resourceURL, urlErr := buildCreatedResourceURL(route, argMap, targetURL, id)
				if urlErr == nil {
					snap.ResourceURL = resourceURL
					resp, getErr := r.doGET(ctx, resourceURL, authHeader, authValue)
					if getErr == nil {
						applyResponseToSnapshot(&snap, resp)
						return marshalRESTSnapshot(snap)
					}
					if errors.Is(getErr, context.Canceled) || errors.Is(getErr, context.DeadlineExceeded) {
						return nil, getErr
					}
				}
			}
		}

		setSnapshotBody(&snap, toolResult)
		return marshalRESTSnapshot(snap)

	case http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodGet:
		resp, err := r.doGET(ctx, targetURL, authHeader, authValue)
		if err != nil {
			return nil, fmt.Errorf("rest adapter: capture after state for %q: %w", toolName, err)
		}
		applyResponseToSnapshot(&snap, resp)
		return marshalRESTSnapshot(snap)

	default:
		return nil, fmt.Errorf("rest adapter: unsupported route HTTP method %q", route.Method)
	}
}

// BuildInversePlan constructs a credential-free inverse HTTP plan from the
// captured beforeState and afterState. Auth header/env references are stored
// without resolving secret values so credentials are never persisted.
func (r *REST) BuildInversePlan(toolName string, args json.RawMessage, beforeState json.RawMessage, afterState json.RawMessage) (json.RawMessage, error) {
	route, ok := r.findRoute(toolName)
	if !ok {
		return nil, fmt.Errorf("rest adapter: no route configured for tool %q", toolName)
	}

	if len(beforeState) == 0 {
		return nil, errors.New("rest adapter: before_state is required to build inverse plan")
	}

	var before restSnapshot
	if err := json.Unmarshal(beforeState, &before); err != nil {
		return nil, fmt.Errorf("rest adapter: decode before_state: %w", err)
	}
	if before.URL == "" {
		return nil, errors.New("rest adapter: before_state missing url")
	}

	var after restSnapshot
	if len(afterState) > 0 {
		_ = json.Unmarshal(afterState, &after)
	}

	method := normalizeHTTPMethod(before.Method)
	if method == "" {
		method = normalizeHTTPMethod(route.Method)
	}

	plan := restInversePlan{
		Adapter:    restAdapterName,
		ToolName:   toolName,
		AuthHeader: route.AuthHeader,
		AuthEnv:    route.AuthEnv,
	}

	switch method {
	case http.MethodPost:
		targetURL := after.ResourceURL
		if targetURL == "" {
			extractedID := after.ExtractedID
			if extractedID == "" && strings.TrimSpace(route.ResponseIDPath) != "" && len(afterState) > 0 {
				extractedID, _ = extractJSONDotPath(afterState, strings.TrimSpace(route.ResponseIDPath))
			}
			if extractedID == "" {
				return nil, nil
			}

			argMap, err := decodeJSONObject(args)
			if err != nil {
				argMap = nil
			}
			builtURL, err := buildCreatedResourceURL(route, argMap, before.URL, extractedID)
			if err != nil {
				return nil, fmt.Errorf("rest adapter: build created resource url: %w", err)
			}
			targetURL = builtURL
		}

		plan.Method = http.MethodDelete
		plan.URL = targetURL
		return marshalRESTPlan(plan)

	case http.MethodPut, http.MethodPatch:
		plan.URL = before.URL
		if before.Existed {
			plan.Method = method
			plan.ContentType = before.ContentType
			plan.Body = before.Body
			plan.BodyRaw = before.BodyRaw
		} else {
			plan.Method = http.MethodDelete
		}
		return marshalRESTPlan(plan)

	case http.MethodDelete:
		if !before.Existed {
			return nil, nil
		}

		plan.URL = before.URL
		plan.ContentType = before.ContentType
		plan.Body = before.Body
		plan.BodyRaw = before.BodyRaw
		if templateHasResourceID(route) {
			plan.Method = http.MethodPut
		} else {
			plan.Method = http.MethodPost
		}
		return marshalRESTPlan(plan)

	default:
		return nil, nil
	}
}

// ExecuteRollback replays an inverse REST plan, resolving auth credentials via
// SecretResolver (and process environment variables only when DisableEnvAuth is
// false) at execution time and retrying only transient 429/5xx failures.
func (r *REST) ExecuteRollback(ctx context.Context, inversePlan json.RawMessage) error {
	if r == nil {
		return errors.New("rest adapter: adapter is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(inversePlan) == 0 {
		return errors.New("rest adapter: inverse_plan is empty")
	}

	var plan restInversePlan
	if err := json.Unmarshal(inversePlan, &plan); err != nil {
		return fmt.Errorf("rest adapter: decode inverse_plan: %w", err)
	}

	method := normalizeHTTPMethod(plan.Method)
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return fmt.Errorf("rest adapter: unsupported rollback HTTP method %q", plan.Method)
	}

	parsedURL, err := url.Parse(strings.TrimSpace(plan.URL))
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return fmt.Errorf("rest adapter: invalid rollback url %q", plan.URL)
	}

	authHeader, authValue, err := r.resolveRESTAuth(ctx, plan.AuthHeader, plan.AuthEnv)
	if err != nil {
		return err
	}

	body := plan.bodyBytes()
	contentType := plan.ContentType
	if len(body) > 0 && strings.TrimSpace(contentType) == "" {
		contentType = "application/json"
	}

	resp, err := r.doRequest(ctx, method, plan.URL, authHeader, authValue, contentType, body, method == http.MethodDelete)
	if err != nil {
		return fmt.Errorf("rest adapter: execute rollback %s %q: %w", method, plan.URL, err)
	}

	if resp.statusCode >= 200 && resp.statusCode <= 299 {
		return nil
	}
	if method == http.MethodDelete && resp.statusCode == http.StatusNotFound {
		return nil
	}

	return &httpStatusError{
		method:     method,
		statusCode: resp.statusCode,
		body:       truncateBodySnippet(resp.body),
	}
}

func (r *REST) findRoute(toolName string) (policy.RESTAdapterConfig, bool) {
	if r == nil {
		return policy.RESTAdapterConfig{}, false
	}
	for _, route := range r.routes {
		if route.ToolName == toolName {
			return route, true
		}
	}
	return policy.RESTAdapterConfig{}, false
}

func (r *REST) doGET(ctx context.Context, targetURL, authHeader, authValue string) (restResponse, error) {
	return r.doRequest(ctx, http.MethodGet, targetURL, authHeader, authValue, "", nil, true)
}

func (r *REST) doRequest(
	ctx context.Context,
	method string,
	targetURL string,
	authHeader string,
	authValue string,
	contentType string,
	body []byte,
	allowNotFound bool,
) (restResponse, error) {
	if r == nil {
		return restResponse{}, errors.New("rest adapter: adapter is nil")
	}

	client := r.client
	if client == nil {
		client = &http.Client{Timeout: defaultRESTTimeout}
	}
	if authValue != "" && strings.TrimSpace(authHeader) != "" {
		client = withCrossOriginHeaderStrip(client, authHeader)
	}

	return retry.DoValue(ctx, func(ctx context.Context) (restResponse, error) {
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}

		req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
		if err != nil {
			return restResponse{}, fmt.Errorf("rest adapter: create request: %w", err)
		}
		if authValue != "" {
			req.Header.Set(authHeader, authValue)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return restResponse{}, &transportError{
				err:       err,
				retryable: method == http.MethodGet,
			}
		}
		defer func() { _ = resp.Body.Close() }()

		data, readErr := readLimitedBody(resp.Body, maxRESTResponseBytes)
		if readErr != nil {
			return restResponse{}, readErr
		}

		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			return restResponse{
				statusCode:  resp.StatusCode,
				contentType: resp.Header.Get("Content-Type"),
				body:        data,
			}, nil
		}

		if allowNotFound && resp.StatusCode == http.StatusNotFound {
			return restResponse{
				statusCode:  resp.StatusCode,
				contentType: resp.Header.Get("Content-Type"),
				body:        data,
			}, nil
		}

		statusErr := &httpStatusError{
			method:     method,
			statusCode: resp.StatusCode,
			body:       truncateBodySnippet(data),
		}
		if isRetryableHTTPStatus(resp.StatusCode) {
			if d, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				return restResponse{}, retry.After(statusErr, d)
			}
		}

		return restResponse{}, statusErr
	}, retry.WithRetryIf(shouldRetryRESTError))
}

func withCrossOriginHeaderStrip(base *http.Client, authHeader string) *http.Client {
	wrapped := *base
	prevCheck := base.CheckRedirect
	wrapped.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if prevCheck != nil {
			if err := prevCheck(req, via); err != nil {
				return err
			}
		} else if len(via) >= maxRESTRedirects {
			return fmt.Errorf("rest adapter: stopped after %d redirects", maxRESTRedirects)
		}

		if len(via) > 0 && (!netutil.IsSameOrigin(req.URL, via[0].URL) || !netutil.IsSameOrigin(req.URL, via[len(via)-1].URL)) {
			req.Header.Del(authHeader)
		}

		return nil
	}

	return &wrapped
}

func shouldRetryRESTError(err error) bool {
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, netutil.ErrBlockedAddress) {
		return false
	}
	if statusErr, ok := errors.AsType[*httpStatusError](err); ok {
		return isRetryableHTTPStatus(statusErr.statusCode)
	}
	if transErr, ok := errors.AsType[*transportError](err); ok {
		return transErr.retryable
	}
	return false
}

func isRetryableHTTPStatus(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || (statusCode >= 500 && statusCode <= 599)
}

func parseRetryAfter(raw string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}

	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if secs < 0 {
			return 0, true
		}
		if secs > maxRetryAfterSeconds {
			return time.Duration(math.MaxInt64), true
		}
		return time.Duration(secs) * time.Second, true
	}

	if t, err := http.ParseTime(trimmed); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0, true
		}
		return d, true
	}

	return 0, false
}

func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("rest adapter: read response body: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("rest adapter: response body exceeds limit of %d bytes", limit)
	}
	return data, nil
}

func (r *REST) resolveRESTAuth(ctx context.Context, headerName, envVar string) (string, string, error) {
	envName := strings.TrimSpace(envVar)
	if envName == "" {
		return "", "", nil
	}

	header := strings.TrimSpace(headerName)
	if header == "" {
		header = defaultAuthHeader
	}

	orgID := strings.TrimSpace(OrgIDFromContext(ctx))

	if r != nil && r.disableEnvAuth {
		if r.secretResolver == nil {
			return "", "", fmt.Errorf("rest adapter: secret resolver is required to resolve %q", envName)
		}
		if orgID == "" {
			return "", "", fmt.Errorf("rest adapter: organization id is required to resolve %q", envName)
		}

		val, err := r.secretResolver.Resolve(ctx, orgID, envName)
		if err != nil {
			return "", "", fmt.Errorf("rest adapter: resolve connector secret %q: %w", envName, err)
		}
		if strings.TrimSpace(val) == "" {
			return "", "", fmt.Errorf("rest adapter: resolved connector secret %q is empty", envName)
		}

		return header, val, nil
	}

	if r != nil && r.secretResolver != nil && orgID != "" {
		val, err := r.secretResolver.Resolve(ctx, orgID, envName)
		if err == nil {
			if strings.TrimSpace(val) == "" {
				return "", "", fmt.Errorf("rest adapter: resolved connector secret %q is empty", envName)
			}

			return header, val, nil
		}
		if !errors.Is(err, apperr.ErrNotFound) {
			return "", "", fmt.Errorf("rest adapter: resolve connector secret %q: %w", envName, err)
		}
	}

	val := os.Getenv(envName)
	if strings.TrimSpace(val) == "" {
		return "", "", fmt.Errorf("rest adapter: required auth env %q is unset or empty", envName)
	}

	return header, val, nil
}

func normalizeHTTPMethod(method string) string {
	return strings.ToUpper(strings.TrimSpace(method))
}

func decodeJSONObject(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()

	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return map[string]any{}, nil
	}
	return obj, nil
}

func buildRouteURL(baseRaw, pathTemplate string, args map[string]any) (string, error) {
	renderedPath, err := renderPathTemplate(pathTemplate, args)
	if err != nil {
		return "", err
	}
	return joinBaseURL(baseRaw, renderedPath)
}

func renderPathTemplate(tmpl string, args map[string]any) (string, error) {
	if strings.TrimSpace(tmpl) == "" {
		return "", errors.New("rest adapter: path_template must not be empty")
	}

	var b strings.Builder
	b.Grow(len(tmpl))

	for i := 0; i < len(tmpl); {
		switch tmpl[i] {
		case '{':
			end := strings.IndexByte(tmpl[i+1:], '}')
			if end < 0 {
				return "", fmt.Errorf("rest adapter: path_template %q has unclosed '{'", tmpl)
			}
			key := tmpl[i+1 : i+1+end]
			if strings.TrimSpace(key) == "" || strings.ContainsRune(key, '{') {
				return "", fmt.Errorf("rest adapter: path_template %q has invalid placeholder", tmpl)
			}

			rawVal, exists := args[key]
			if !exists {
				return "", fmt.Errorf("rest adapter: missing path template placeholder %q in tool arguments", key)
			}

			strVal, err := scalarToString(rawVal)
			if err != nil {
				return "", fmt.Errorf("rest adapter: path template placeholder %q: %w", key, err)
			}
			if strVal == "" {
				return "", fmt.Errorf("rest adapter: path template placeholder %q must not be empty", key)
			}
			if strVal == "." || strVal == ".." {
				return "", fmt.Errorf("rest adapter: path template placeholder %q must not be %q", key, strVal)
			}

			b.WriteString(url.PathEscape(strVal))
			i += end + 2

		case '}':
			return "", fmt.Errorf("rest adapter: path_template %q has unmatched '}'", tmpl)

		default:
			b.WriteByte(tmpl[i])
			i++
		}
	}

	return b.String(), nil
}

func joinBaseURL(baseRaw, renderedPath string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(baseRaw))
	if err != nil {
		return "", fmt.Errorf("rest adapter: parse base_url %q: %w", baseRaw, err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return "", fmt.Errorf("rest adapter: base_url %q must include http/https scheme and host", baseRaw)
	}

	pathPart, queryPart, hasQuery := strings.Cut(renderedPath, "?")
	baseEscaped := strings.TrimRight(base.EscapedPath(), "/")
	relEscaped := "/" + strings.TrimLeft(pathPart, "/")

	joinedEscaped := baseEscaped + relEscaped
	unescapedPath, err := url.PathUnescape(joinedEscaped)
	if err != nil {
		return "", fmt.Errorf("rest adapter: unescape joined path %q: %w", joinedEscaped, err)
	}

	out := *base
	out.Path = unescapedPath
	out.RawPath = joinedEscaped
	if hasQuery {
		if out.RawQuery != "" {
			out.RawQuery += "&" + queryPart
		} else {
			out.RawQuery = queryPart
		}
	}

	return out.String(), nil
}

func buildCreatedResourceURL(route policy.RESTAdapterConfig, args map[string]any, collectionURL, createdID string) (string, error) {
	idField := strings.TrimSpace(route.IDField)
	if idField != "" && strings.Contains(route.PathTemplate, "{"+idField+"}") {
		merged := make(map[string]any, len(args)+1)
		for k, v := range args {
			merged[k] = v
		}
		merged[idField] = createdID
		return buildRouteURL(route.BaseURL, route.PathTemplate, merged)
	}

	return appendURLPathSegment(collectionURL, createdID)
}

func appendURLPathSegment(rawURL, segment string) (string, error) {
	if segment == "" || segment == "." || segment == ".." {
		return "", fmt.Errorf("rest adapter: invalid resource path segment %q", segment)
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("rest adapter: parse url %q: %w", rawURL, err)
	}

	joinedEscaped := strings.TrimRight(u.EscapedPath(), "/") + "/" + url.PathEscape(segment)
	unescapedPath, err := url.PathUnescape(joinedEscaped)
	if err != nil {
		return "", fmt.Errorf("rest adapter: unescape resource path %q: %w", joinedEscaped, err)
	}

	out := *u
	out.Path = unescapedPath
	out.RawPath = joinedEscaped
	return out.String(), nil
}

func templateHasResourceID(route policy.RESTAdapterConfig) bool {
	if idField := strings.TrimSpace(route.IDField); idField != "" {
		if strings.Contains(route.PathTemplate, "{"+idField+"}") {
			return true
		}
	}
	return strings.Contains(route.PathTemplate, "{") && strings.Contains(route.PathTemplate, "}")
}

func extractJSONDotPath(raw json.RawMessage, dotPath string) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || strings.TrimSpace(dotPath) == "" {
		return "", false
	}

	val, err := decodeJSONValue(trimmed)
	if err != nil {
		return "", false
	}

	if id, ok := lookupDotPath(val, dotPath); ok {
		return id, true
	}

	obj, ok := val.(map[string]any)
	if !ok {
		return "", false
	}

	if structured, exists := obj["structuredContent"]; exists {
		if id, ok := lookupDotPath(structured, dotPath); ok {
			return id, true
		}
	}

	content, ok := obj["content"].([]any)
	if !ok {
		return "", false
	}
	for _, item := range content {
		part, ok := item.(map[string]any)
		if !ok {
			continue
		}
		text, ok := part["text"].(string)
		if !ok || strings.TrimSpace(text) == "" {
			continue
		}
		embedded, err := decodeJSONValue([]byte(text))
		if err != nil {
			continue
		}
		if id, ok := lookupDotPath(embedded, dotPath); ok {
			return id, true
		}
	}

	return "", false
}

func lookupDotPath(root any, dotPath string) (string, bool) {
	cur := root
	for segment := range strings.SplitSeq(dotPath, ".") {
		if segment == "" {
			return "", false
		}
		switch node := cur.(type) {
		case map[string]any:
			next, exists := node[segment]
			if !exists {
				return "", false
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(segment)
			if err != nil || idx < 0 || idx >= len(node) {
				return "", false
			}
			cur = node[idx]
		default:
			return "", false
		}
	}

	strVal, err := scalarToString(cur)
	if err != nil || strVal == "" {
		return "", false
	}
	return strVal, true
}

func decodeJSONValue(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func scalarToString(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case json.Number:
		return x.String(), nil
	case bool:
		return strconv.FormatBool(x), nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	case int:
		return strconv.Itoa(x), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	case nil:
		return "", errors.New("value must not be null")
	default:
		return "", fmt.Errorf("value must be a scalar, got %T", v)
	}
}

func applyResponseToSnapshot(snap *restSnapshot, resp restResponse) {
	snap.StatusCode = resp.statusCode
	snap.ContentType = resp.contentType
	if resp.statusCode == http.StatusNotFound {
		snap.Existed = false
		return
	}
	snap.Existed = true
	setSnapshotBody(snap, resp.body)
}

func setSnapshotBody(snap *restSnapshot, body []byte) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return
	}
	if json.Valid(trimmed) {
		snap.Body = slices.Clone(trimmed)
		return
	}
	snap.BodyRaw = string(body)
}

func (p restInversePlan) bodyBytes() []byte {
	if len(p.Body) > 0 {
		return p.Body
	}
	if p.BodyRaw != "" {
		return []byte(p.BodyRaw)
	}
	return nil
}

func marshalRESTSnapshot(snap restSnapshot) (json.RawMessage, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, fmt.Errorf("rest adapter: encode snapshot: %w", err)
	}
	return raw, nil
}

func marshalRESTPlan(plan restInversePlan) (json.RawMessage, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return nil, fmt.Errorf("rest adapter: encode inverse plan: %w", err)
	}
	return raw, nil
}

func truncateBodySnippet(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	runes := []rune(trimmed)
	if len(runes) <= maxErrorBodySnippet {
		return trimmed
	}
	return string(runes[:maxErrorBodySnippet]) + "..."
}
