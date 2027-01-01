package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/firstaxel/monitoring/gen/auth/v1/authv1connect"
)

const (
	// RefreshCookieName is the HttpOnly cookie carrying refresh tokens in
	// browser cookie mode.
	RefreshCookieName = "au_refresh"
	// RefreshCookiePath restricts the refresh cookie to AuthService endpoints.
	RefreshCookiePath = "/auth.v1.AuthService/"
	// RefreshCookieMaxAge sets the refresh cookie lifetime to 30 days.
	RefreshCookieMaxAge = 2592000
	// HeaderAuthCookieMode activates browser HttpOnly refresh-cookie bridging.
	HeaderAuthCookieMode = "X-Auth-Cookie-Mode"

	maxAuthResponseBytes int64 = 1 << 20
)

type cookieBridgeContextKey struct{}

type cookieBridgeState struct {
	interceptResponse bool
	secure            bool
}

// CookieBridge transparently moves AuthService refresh tokens into an HttpOnly
// cookie for browser clients while leaving non-browser JSON/API-key clients
// untouched.
type CookieBridge struct {
	allowlist      *OriginAllowlist
	trustedProxies *ClientIPExtractor
	cookieSecure   bool
}

// NewCookieBridge constructs a CookieBridge enforcing strict Origin checks
// against allowlist on cookie-authenticated RefreshToken and Logout requests.
func NewCookieBridge(allowlist *OriginAllowlist, trustedProxies *ClientIPExtractor, cookieSecure bool) *CookieBridge {
	return &CookieBridge{
		allowlist:      allowlist,
		trustedProxies: trustedProxies,
		cookieSecure:   cookieSecure,
	}
}

// Middleware enforces CSRF Origin validation for cookie-mode auth RPCs, injects
// the refresh cookie value into RefreshToken/Logout JSON requests when omitted,
// strips cookie-mode and refresh-cookie headers before forwarding upstream, and
// attaches per-request state used by ModifyResponse.
func (b *CookieBridge) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		procedure := r.URL.Path
		isTokenIssue := isTokenIssueProcedure(procedure)
		isRefresh := procedure == authv1connect.AuthServiceRefreshTokenProcedure
		isLogout := procedure == authv1connect.AuthServiceLogoutProcedure

		if !isTokenIssue && !isLogout {
			next.ServeHTTP(w, r)
			return
		}

		headerMode := isCookieModeHeaderSet(r.Header)
		refreshToken, hasCookie := readRefreshCookie(r)
		cookieMode := headerMode || ((isRefresh || isLogout) && hasCookie)

		// Always strip the gateway-only header before forwarding upstream.
		r.Header.Del(HeaderAuthCookieMode)

		if !cookieMode {
			next.ServeHTTP(w, r)
			return
		}

		origin, validOriginHeader := singleOriginHeader(r.Header)
		if isRefresh || isLogout {
			if !validOriginHeader || !b.allowlist.IsExplicitlyAllowed(origin) {
				writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, "origin is not allowed for cookie authentication")
				return
			}
		} else if !validOriginHeader || (origin != "" && !b.allowlist.IsExplicitlyAllowed(origin)) {
			writeConnectError(w, http.StatusForbidden, connectCodePermissionDenied, "origin is not allowed for cookie authentication")
			return
		}

		// Never forward the refresh cookie itself upstream.
		stripCookieByName(r.Header, RefreshCookieName)

		if (isRefresh || isLogout) && hasCookie && r.Method == http.MethodPost && isJSONContentType(r.Header.Get("Content-Type")) && isIdentityEncoding(r.Header.Get("Content-Encoding")) {
			if err := injectRefreshTokenJSON(r, refreshToken); err != nil {
				if isMaxBytesError(err) {
					writePayloadTooLarge(w, true)
					return
				}
				writeConnectError(w, http.StatusBadRequest, connectCodeInvalidArgument, "invalid JSON request body")
				return
			}
		}

		secure := b.cookieSecure || isHTTPSRequest(r, b.trustedProxies)
		state := &cookieBridgeState{
			interceptResponse: isTokenIssue && r.Method == http.MethodPost,
			secure:            secure,
		}

		if state.interceptResponse {
			// Ensure upstream returns uncompressed JSON so the bridge can strip
			// refresh tokens without decoding arbitrary encodings.
			r.Header.Set("Accept-Encoding", "identity")
			r.Header.Set("Connect-Accept-Encoding", "identity")
		}

		r = r.WithContext(context.WithValue(r.Context(), cookieBridgeContextKey{}, state))

		if isLogout {
			lw := &logoutCookieWriter{
				ResponseWriter: w,
				secure:         secure,
			}
			next.ServeHTTP(lw, r)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// ModifyResponse intercepts AuthService JSON responses when cookie mode is
// active on the request, moving refreshToken/refresh_token into Set-Cookie and
// stripping it from the JSON body. Non-JSON and streaming responses pass
// through unmodified.
func (*CookieBridge) ModifyResponse(resp *http.Response) error {
	if resp == nil || resp.Request == nil {
		return nil
	}
	state, ok := resp.Request.Context().Value(cookieBridgeContextKey{}).(*cookieBridgeState)
	if !ok || state == nil {
		return nil
	}

	if !state.interceptResponse {
		return nil
	}

	addVary(resp.Header, "Cookie")
	resp.Header.Set("Cache-Control", "no-store")
	resp.Header.Set("Pragma", "no-cache")

	if resp.StatusCode != http.StatusOK || resp.Body == nil {
		return nil
	}

	if !isJSONContentType(resp.Header.Get("Content-Type")) || !isIdentityEncoding(resp.Header.Get("Content-Encoding")) {
		return nil
	}

	origBody := resp.Body
	limited := io.LimitReader(origBody, maxAuthResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		_ = origBody.Close()
		return err
	}
	if int64(len(raw)) > maxAuthResponseBytes {
		// Response exceeds safe buffering cap; stream remainder unmodified.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(raw), origBody),
			Closer: origBody,
		}
		return nil
	}
	_ = origBody.Close()

	token, rewritten, changed := extractAndStripRefreshToken(raw)
	if !changed {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		resp.ContentLength = int64(len(raw))
		return nil
	}

	if isSafeCookieValue(token) {
		cookie := &http.Cookie{
			Name:     RefreshCookieName,
			Value:    token,
			Path:     RefreshCookiePath,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   state.secure,
			MaxAge:   RefreshCookieMaxAge,
		}
		resp.Header.Add("Set-Cookie", cookie.String())
	}

	resp.Body = io.NopCloser(bytes.NewReader(rewritten))
	resp.ContentLength = int64(len(rewritten))
	resp.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
	resp.Header.Del("Transfer-Encoding")
	return nil
}

type logoutCookieWriter struct {
	http.ResponseWriter
	secure      bool
	wroteHeader bool
}

func (w *logoutCookieWriter) WriteHeader(statusCode int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		addVary(w.Header(), "Cookie")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		// Clear the refresh cookie only when upstream Logout succeeded (2xx),
		// so an expired access JWT (401) or bad request (400) never orphans
		// the active session before the browser can refresh and retry Logout.
		if statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices {
			w.Header().Add("Set-Cookie", clearingRefreshCookie(w.secure).String())
		}
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *logoutCookieWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *logoutCookieWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func clearingRefreshCookie(secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     RefreshCookieName,
		Value:    "",
		Path:     RefreshCookiePath,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	}
}

func isTokenIssueProcedure(procedure string) bool {
	switch procedure {
	case authv1connect.AuthServiceRegisterProcedure,
		authv1connect.AuthServiceLoginProcedure,
		authv1connect.AuthServiceOAuthCallbackProcedure,
		authv1connect.AuthServiceRefreshTokenProcedure:
		return true
	default:
		return false
	}
}

func isCookieModeHeaderSet(h http.Header) bool {
	values := h.Values(HeaderAuthCookieMode)
	return len(values) == 1 && strings.TrimSpace(values[0]) == "1"
}

func readRefreshCookie(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(RefreshCookieName)
	if err != nil {
		return "", false
	}
	val := strings.TrimSpace(cookie.Value)
	if val == "" {
		return "", false
	}
	return val, true
}

func stripCookieByName(h http.Header, name string) {
	rawCookies := h.Values("Cookie")
	if len(rawCookies) == 0 {
		return
	}
	req := http.Request{Header: http.Header{"Cookie": rawCookies}}
	var kept []string
	for _, c := range req.Cookies() {
		if c.Name != name {
			kept = append(kept, c.String())
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

func injectRefreshTokenJSON(r *http.Request, refreshToken string) error {
	var raw []byte
	if r.Body != nil && r.Body != http.NoBody {
		var err error
		raw, err = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return err
		}
	}

	var obj map[string]any
	if len(bytes.TrimSpace(raw)) == 0 {
		obj = make(map[string]any, 1)
	} else {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			return err
		}
		if obj == nil {
			obj = make(map[string]any, 1)
		}
	}

	if hasNonEmptyStringField(obj, "refreshToken") || hasNonEmptyStringField(obj, "refresh_token") {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		r.TransferEncoding = nil
		r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		r.Header.Del("Transfer-Encoding")
		return nil
	}

	obj["refreshToken"] = refreshToken
	updated, err := json.Marshal(obj)
	if err != nil {
		return err
	}

	r.Body = io.NopCloser(bytes.NewReader(updated))
	r.ContentLength = int64(len(updated))
	r.TransferEncoding = nil
	r.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	r.Header.Del("Transfer-Encoding")
	return nil
}

func extractAndStripRefreshToken(raw []byte) (token string, rewritten []byte, changed bool) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", nil, false
	}

	// Protobuf AuthService responses nest refresh_token inside "tokens".
	if tokensVal, ok := obj["tokens"].(map[string]any); ok {
		if t, found := popRefreshToken(tokensVal); found {
			token = t
			changed = true
		}
	}

	// Also handle flat responses carrying top-level refreshToken/refresh_token.
	if t, found := popRefreshToken(obj); found {
		if token == "" {
			token = t
		}
		changed = true
	}

	if !changed {
		return "", nil, false
	}

	out, err := json.Marshal(obj)
	if err != nil {
		return "", nil, false
	}
	return token, out, true
}

func popRefreshToken(m map[string]any) (string, bool) {
	var token string
	found := false
	for _, key := range []string{"refreshToken", "refresh_token"} {
		raw, exists := m[key]
		if !exists {
			continue
		}
		if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" && token == "" {
			token = strings.TrimSpace(s)
		}
		delete(m, key)
		found = true
	}
	return token, found
}

func hasNonEmptyStringField(m map[string]any, key string) bool {
	v, ok := m[key]
	if !ok {
		return false
	}
	s, ok := v.(string)
	return ok && strings.TrimSpace(s) != ""
}

func isJSONContentType(contentType string) bool {
	if strings.TrimSpace(contentType) == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func isIdentityEncoding(encoding string) bool {
	trimmed := strings.TrimSpace(encoding)
	return trimmed == "" || strings.EqualFold(trimmed, "identity")
}

func isSafeCookieValue(v string) bool {
	if v == "" {
		return false
	}
	for i := range len(v) {
		b := v[i]
		if b <= 0x20 || b == 0x7f || b == ';' || b == '"' || b == '\\' || b == ',' {
			return false
		}
	}
	return true
}
