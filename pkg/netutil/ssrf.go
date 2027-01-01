// Package netutil provides SSRF-protected HTTP transport and client helpers
// for outbound server-side requests.
package netutil

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrBlockedAddress is returned when a target IP or hostname resolves to an
// address disallowed by the SSRF policy.
var ErrBlockedAddress = errors.New("netutil: destination address is blocked by SSRF policy")

const (
	defaultDialTimeout   = 30 * time.Second
	defaultDialKeepAlive = 30 * time.Second
	defaultHTTPTimeout   = 30 * time.Second
	maxAllowedRedirects  = 10
	httpScheme           = "http"
	httpsScheme          = "https"
)

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this host on this network".
	netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 carrier-grade NAT.
	netip.MustParsePrefix("192.0.0.0/24"),       // RFC 6890 IETF protocol assignments.
	netip.MustParsePrefix("192.0.2.0/24"),       // RFC 5737 TEST-NET-1 documentation.
	netip.MustParsePrefix("198.18.0.0/15"),      // RFC 2544 benchmarking.
	netip.MustParsePrefix("198.51.100.0/24"),    // RFC 5737 TEST-NET-2 documentation.
	netip.MustParsePrefix("203.0.113.0/24"),     // RFC 5737 TEST-NET-3 documentation.
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved and limited broadcast (255.255.255.255).
	netip.MustParsePrefix("255.255.255.255/32"), // Limited broadcast (explicit).
	netip.MustParsePrefix("::ffff:0:0:0/96"),    // RFC 2765 IPv4-translated IPv6.
	netip.MustParsePrefix("64:ff9b::/96"),       // RFC 6052 well-known NAT64.
	netip.MustParsePrefix("64:ff9b:1::/48"),     // RFC 8215 local-use NAT64.
	netip.MustParsePrefix("100::/64"),           // RFC 6666 discard-only IPv6.
	netip.MustParsePrefix("2001::/32"),          // RFC 4380 Teredo tunneling.
	netip.MustParsePrefix("2001:db8::/32"),      // RFC 3849 IPv6 documentation.
	netip.MustParsePrefix("2002::/16"),          // RFC 3056 6to4 transition.
}

var sensitiveRedirectHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"X-API-Key",
	"API-Key",
	"X-Auth-Token",
	"Private-Token",
}

// IsSameOrigin reports whether a and b share the same scheme, host, and
// effective port (defaulting to 80 for http and 443 for https).
func IsSameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}

	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}

	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}

	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}

	switch strings.ToLower(u.Scheme) {
	case httpScheme:
		return "80"
	case httpsScheme:
		return "443"
	default:
		return ""
	}
}

// ValidateIP rejects IP addresses that target local, private, link-local,
// metadata, CGNAT, unspecified, multicast, or broadcast networks. IPv4-mapped
// IPv6 addresses are unmapped before classification.
func ValidateIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid ip address", ErrBlockedAddress)
	}

	if ip.Zone() != "" {
		return fmt.Errorf("%w: zone-scoped address %s", ErrBlockedAddress, ip)
	}

	addr := ip.Unmap()

	if addr.IsLoopback() ||
		addr.IsUnspecified() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
	}

	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
		}
	}

	return nil
}

// NewSSRFProtectedTransport returns a cloned *http.Transport whose DialContext
// resolves DNS, validates every returned IP with ValidateIP, and dials the
// validated literal IP directly to prevent DNS rebinding (TOCTOU). When
// allowPrivate is true, private and loopback destinations remain permitted.
func NewSSRFProtectedTransport(allowPrivate bool) *http.Transport {
	base, ok := http.DefaultTransport.(*http.Transport)
	var transport *http.Transport
	if ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}

	dialer := &net.Dialer{
		Timeout:   defaultDialTimeout,
		KeepAlive: defaultDialKeepAlive,
	}

	if allowPrivate {
		transport.DialContext = dialer.DialContext
		return transport
	}

	// Disable ambient HTTP(S)_PROXY env vars so requests cannot bypass
	// DialContext IP validation through an outbound proxy.
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialSSRFProtected(ctx, dialer, net.DefaultResolver, network, addr)
	}

	return transport
}

// NewSSRFProtectedHTTPClient returns an *http.Client using
// NewSSRFProtectedTransport(allowPrivate) with redirect scheme and hop limits.
func NewSSRFProtectedHTTPClient(allowPrivate bool) *http.Client {
	return &http.Client{
		Transport: NewSSRFProtectedTransport(allowPrivate),
		Timeout:   defaultHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxAllowedRedirects {
				return fmt.Errorf("netutil: stopped after %d redirects", maxAllowedRedirects)
			}

			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != httpScheme && scheme != httpsScheme {
				return fmt.Errorf("netutil: unsupported redirect scheme %q", req.URL.Scheme)
			}

			if !allowPrivate {
				if ip, err := netip.ParseAddr(req.URL.Hostname()); err == nil {
					if validateErr := ValidateIP(ip); validateErr != nil {
						return validateErr
					}
				}
			}

			if len(via) > 0 && (!IsSameOrigin(req.URL, via[0].URL) || !IsSameOrigin(req.URL, via[len(via)-1].URL)) {
				for _, header := range sensitiveRedirectHeaders {
					req.Header.Del(header)
				}
			}

			return nil
		},
	}
}

func dialSSRFProtected(
	ctx context.Context,
	dialer *net.Dialer,
	resolver *net.Resolver,
	network string,
	addr string,
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("netutil: parse dial address %q: %w", addr, err)
	}

	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if validateErr := ValidateIP(ip); validateErr != nil {
			return nil, validateErr
		}

		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
	}

	ips, err := resolver.LookupNetIP(ctx, ipNetwork(network), host)
	if err != nil {
		return nil, fmt.Errorf("netutil: resolve %q: %w", host, err)
	}

	if len(ips) == 0 {
		return nil, fmt.Errorf("netutil: host %q resolved to no ip addresses", host)
	}

	for _, ip := range ips {
		if validateErr := ValidateIP(ip); validateErr != nil {
			return nil, fmt.Errorf("netutil: host %q resolved to blocked address: %w", host, validateErr)
		}
	}

	var lastErr error
	for _, ip := range ips {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if dialErr == nil {
			return conn, nil
		}

		lastErr = dialErr
	}

	return nil, lastErr
}

func ipNetwork(network string) string {
	switch network {
	case "tcp4", "udp4", "ip4":
		return "ip4"
	case "tcp6", "udp6", "ip6":
		return "ip6"
	default:
		return "ip"
	}
}
