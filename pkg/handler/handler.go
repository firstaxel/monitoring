package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/middleware"
)

// toConnectError maps application and sentinel errors to Connect-Go RPC errors.
// Unexpected internal errors are logged with context and masked from callers.
func toConnectError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}

	if _, ok := errors.AsType[*connect.Error](err); ok {
		return err
	}

	if appErr, ok := errors.AsType[*apperr.Error](err); ok {
		code := connectCodeFromAppErr(appErr)
		if appErr.Status >= http.StatusInternalServerError {
			slog.ErrorContext(ctx, "rpc failed", slog.Any("error", err))
		}

		msg := strings.TrimSpace(appErr.Message)
		if msg == "" {
			msg = http.StatusText(appErr.Status)
		}

		if msg == "" {
			msg = "internal error"
		}

		return connect.NewError(code, errors.New(msg))
	}

	switch {
	case errors.Is(err, apperr.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, errors.New(apperr.ErrNotFound.Error()))
	case errors.Is(err, apperr.ErrValidation):
		return connect.NewError(connect.CodeInvalidArgument, errors.New(apperr.ErrValidation.Error()))
	case errors.Is(err, apperr.ErrConflict):
		return connect.NewError(connect.CodeAborted, errors.New(apperr.ErrConflict.Error()))
	case errors.Is(err, apperr.ErrUnauthorized):
		return connect.NewError(connect.CodeUnauthenticated, errors.New(apperr.ErrUnauthorized.Error()))
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("request canceled"))
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("deadline exceeded"))
	default:
		slog.ErrorContext(ctx, "rpc failed", slog.Any("error", err))

		return connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
}

func connectCodeFromAppErr(appErr *apperr.Error) connect.Code {
	switch appErr.Status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return connect.CodeInvalidArgument
	case http.StatusUnauthorized:
		return connect.CodeUnauthenticated
	case http.StatusForbidden:
		return connect.CodePermissionDenied
	case http.StatusNotFound:
		return connect.CodeNotFound
	case http.StatusConflict:
		return connect.CodeAborted
	case http.StatusTooManyRequests:
		return connect.CodeResourceExhausted
	case http.StatusNotImplemented:
		return connect.CodeUnimplemented
	case http.StatusServiceUnavailable:
		return connect.CodeUnavailable
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return connect.CodeDeadlineExceeded
	}

	switch {
	case errors.Is(appErr, apperr.ErrNotFound):
		return connect.CodeNotFound
	case errors.Is(appErr, apperr.ErrValidation):
		return connect.CodeInvalidArgument
	case errors.Is(appErr, apperr.ErrConflict):
		return connect.CodeAborted
	case errors.Is(appErr, apperr.ErrUnauthorized):
		return connect.CodeUnauthenticated
	default:
		return connect.CodeInternal
	}
}

func resolveTenantID(ctx context.Context, reqTenant *string, defaultTenantID string) (string, error) {
	requested := ""
	if reqTenant != nil {
		requested = strings.TrimSpace(*reqTenant)
	}

	if principal, ok := middleware.PrincipalFromContext(ctx); ok && principal.AuthMethod != middleware.AuthMethodDisabled {
		orgID := strings.TrimSpace(principal.OrgID)
		if orgID == "" {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("authenticated principal is not scoped to an organization"))
		}

		if requested != "" && !strings.EqualFold(requested, orgID) {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("requested tenant does not match authenticated organization"))
		}

		return orgID, nil
	}

	if requested != "" {
		return requested, nil
	}

	return strings.TrimSpace(defaultTenantID), nil
}

func optionalTimestamp(t time.Time) *timestamppb.Timestamp {
	if t.IsZero() {
		return nil
	}

	return timestamppb.New(t)
}

func optionalTimestampPtr(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}

	return timestamppb.New(*t)
}

func optionalJSONString(raw json.RawMessage) *string {
	if len(raw) == 0 {
		return nil
	}

	return new(string(raw))
}

func cloneStringPtr(s *string) *string {
	if s == nil {
		return nil
	}

	return new(*s)
}
