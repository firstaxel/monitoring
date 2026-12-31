// Package handler provides HTTP and Connect-Go RPC handlers for the application.
package handler

import (
	"context"
	"log/slog"
	"net/http"
	"reflect"

	"github.com/firstaxel/monitoring/pkg/respond"
)

// Pinger tests connectivity to a backing service.
type Pinger interface {
	Ping(ctx context.Context) error
}

type healthResponse struct {
	Status string `json:"status"`
}

// Live reports that the process is running. It checks no dependencies, so
// an unavailable database never causes a liveness restart.
func Live(w http.ResponseWriter, r *http.Request) {
	respond.JSON(r.Context(), w, http.StatusOK, healthResponse{
		Status: "ok",
	})
}

// Ready returns a handler that reports whether the service can take traffic by
// pinging every provided backing service. Nil pingers are skipped; if no
// pingers are provided or any ping fails, it responds with 503.
func Ready(pingers ...Pinger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		checked := 0

		for _, p := range pingers {
			if isNilPinger(p) {
				continue
			}

			checked++

			if err := p.Ping(r.Context()); err != nil {
				slog.WarnContext(r.Context(), "readiness check failed", slog.Any("error", err))
				respond.Error(r.Context(), w, http.StatusServiceUnavailable, "unavailable")

				return
			}
		}

		if checked == 0 {
			slog.WarnContext(r.Context(), "readiness check has no configured dependencies")
			respond.Error(r.Context(), w, http.StatusServiceUnavailable, "unavailable")

			return
		}

		respond.JSON(r.Context(), w, http.StatusOK, healthResponse{
			Status: "ok",
		})
	}
}

func isNilPinger(p Pinger) bool {
	if p == nil {
		return true
	}

	v := reflect.ValueOf(p)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}
