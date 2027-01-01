package handler

import (
	"net/http"
	"strings"
)

const (
	corsAllowMethods  = "GET, POST, OPTIONS"
	corsAllowHeaders  = "Connect-Protocol-Version, Connect-Timeout-Ms, Connect-Content-Encoding, Connect-Accept-Encoding, Content-Type, Authorization, X-Org-ID, Grpc-Timeout, Grpc-Encoding, Grpc-Accept-Encoding, X-Grpc-Web, X-User-Agent"
	corsExposeHeaders = "Connect-Protocol-Version, Connect-Content-Encoding, Connect-Accept-Encoding, Grpc-Status, Grpc-Message, Grpc-Status-Details-Bin, Grpc-Encoding, Grpc-Accept-Encoding, X-Request-Id"
	corsMaxAge        = "7200"
)

// CORS returns HTTP middleware supporting browser Connect-Web and gRPC-Web
// clients from the configured allowedOrigins. Exact origin matches and the
// wildcard "*" are supported.
func CORS(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	allowAll := false

	for _, origin := range allowedOrigins {
		trimmed := strings.TrimRight(strings.TrimSpace(origin), "/")
		if trimmed == "" {
			continue
		}

		if trimmed == "*" {
			allowAll = true
		}

		allowed[trimmed] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Add("Vary", "Origin")
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")

			origin := strings.TrimSpace(r.Header.Get("Origin"))
			isPreflight := r.Method == http.MethodOptions &&
				(r.Header.Get("Access-Control-Request-Method") != "" || origin != "")

			_, exactMatch := allowed[origin]
			originAllowed := origin != "" && (allowAll || exactMatch)

			if originAllowed {
				if allowAll {
					h.Set("Access-Control-Allow-Origin", "*")
				} else {
					h.Set("Access-Control-Allow-Origin", origin)
				}

				h.Set("Access-Control-Expose-Headers", corsExposeHeaders)
			}

			if isPreflight {
				if !originAllowed {
					w.WriteHeader(http.StatusForbidden)

					return
				}

				h.Set("Access-Control-Allow-Methods", corsAllowMethods)
				h.Set("Access-Control-Allow-Headers", corsAllowHeaders)
				h.Set("Access-Control-Max-Age", corsMaxAge)
				w.WriteHeader(http.StatusNoContent)

				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
