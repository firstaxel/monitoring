package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/firstaxel/monitoring/pkg/telemetry"
)

const (
	defaultReadyProbeTimeout   = 2 * time.Second
	defaultProxyIdleConns      = 200
	defaultProxyConnsPerHost   = 50
	defaultProxyIdleTimeout    = 90 * time.Second
	defaultProxyConnectTimeout = 5 * time.Second
)

type upstreamTarget struct {
	name   string
	rawURL string
	parsed *url.URL
	proxy  *httputil.ReverseProxy
}

func parseUpstreamURL(name, raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("gateway: %s upstream url is required", name)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("gateway: parse %s upstream url: %w", name, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("gateway: %s upstream url must use http or https scheme", name)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("gateway: %s upstream url host is empty", name)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("gateway: %s upstream url must not contain credentials, query, or fragment", name)
	}
	return u, nil
}

func newProxyTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   defaultProxyConnectTimeout,
		KeepAlive: 30 * time.Second,
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{
			DialContext:         dialer.DialContext,
			MaxIdleConns:        defaultProxyIdleConns,
			MaxIdleConnsPerHost: defaultProxyConnsPerHost,
			IdleConnTimeout:     defaultProxyIdleTimeout,
		}
	}
	tr := base.Clone()
	tr.DialContext = dialer.DialContext
	tr.MaxIdleConns = defaultProxyIdleConns
	tr.MaxIdleConnsPerHost = defaultProxyConnsPerHost
	tr.IdleConnTimeout = defaultProxyIdleTimeout
	tr.ResponseHeaderTimeout = 0 // Do not cut off streaming RPCs waiting for initial headers.
	return tr
}

func newReverseProxy(
	name string,
	target *url.URL,
	transport http.RoundTripper,
	trustedProxies *ClientIPExtractor,
	cookieBridge *CookieBridge,
	tel *telemetry.Provider,
	connectErrors bool,
) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: transport,
		// Flush immediately after every write so server-streaming Connect RPCs
		// (for example WatchRun) deliver events without buffering.
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = pr.In.URL.Path
			pr.Out.URL.RawPath = pr.In.URL.RawPath
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery

			pr.Out.Header.Del("Forwarded")
			pr.Out.Header.Del("X-Real-IP")
			if clientIP := ClientIPFromContext(pr.In.Context()); clientIP != "" {
				pr.Out.Header.Set("X-Forwarded-For", clientIP)
			}
			if isHTTPSRequest(pr.In, trustedProxies) {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			} else {
				pr.Out.Header.Set("X-Forwarded-Proto", "http")
			}

			if tel != nil {
				for k, v := range tel.InjectHeaders(pr.In.Context()) {
					pr.Out.Header.Set(k, v)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if cookieBridge != nil {
				if err := cookieBridge.ModifyResponse(resp); err != nil {
					return err
				}
			}
			deleteInternalHeaders(resp.Header)
			deleteSecurityHeaders(resp.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if isMaxBytesError(err) {
				writePayloadTooLarge(w, connectErrors)
				return
			}
			if errors.Is(err, context.Canceled) {
				slog.DebugContext(r.Context(), "upstream proxy request canceled",
					slog.String("route", name),
					slog.String("path", r.URL.Path),
				)
				return
			}
			if errors.Is(err, context.DeadlineExceeded) {
				slog.WarnContext(r.Context(), "upstream proxy request timed out",
					slog.String("route", name),
					slog.String("path", r.URL.Path),
					slog.Any("error", err),
				)
				if connectErrors {
					writeConnectError(w, http.StatusGatewayTimeout, connectCodeDeadlineExceeded, "upstream service timed out")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusGatewayTimeout)
				_, _ = w.Write([]byte(`{"error":"upstream timeout","status":504}` + "\n"))
				return
			}

			slog.ErrorContext(r.Context(), "upstream proxy error",
				slog.String("route", name),
				slog.String("path", r.URL.Path),
				slog.Any("error", err),
			)
			if connectErrors {
				writeConnectError(w, http.StatusBadGateway, connectCodeUnavailable, "upstream service unavailable")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"upstream unavailable","status":502}` + "\n"))
		},
	}
}

type upstreamPinger struct {
	targets []upstreamTarget
	client  *http.Client
	timeout time.Duration
}

func newUpstreamPinger(targets []upstreamTarget) *upstreamPinger {
	return &upstreamPinger{
		targets: targets,
		client: &http.Client{
			Timeout: defaultReadyProbeTimeout,
		},
		timeout: defaultReadyProbeTimeout,
	}
}

func (p *upstreamPinger) Ping(ctx context.Context) error {
	if len(p.targets) == 0 {
		return errors.New("no upstream services configured")
	}

	probeCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, target := range p.targets {
		wg.Go(func() {
			probeURL := strings.TrimRight(target.rawURL, "/") + "/livez"
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, http.NoBody)
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s probe request: %w", target.name, err))
				mu.Unlock()
				return
			}

			resp, err := p.client.Do(req)
			if err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s unreachable: %w", target.name, err))
				mu.Unlock()
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()

			if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s returned status %d", target.name, resp.StatusCode))
				mu.Unlock()
			}
		})
	}

	wg.Wait()
	return errors.Join(errs...)
}
