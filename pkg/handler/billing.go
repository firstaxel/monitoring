package handler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	billingv1 "github.com/firstaxel/monitoring/gen/billing/v1"
	"github.com/firstaxel/monitoring/gen/billing/v1/billingv1connect"
	"github.com/firstaxel/monitoring/pkg/apperr"
	"github.com/firstaxel/monitoring/pkg/billing"
	"github.com/firstaxel/monitoring/pkg/middleware"
	"github.com/firstaxel/monitoring/pkg/respond"
	"github.com/firstaxel/monitoring/pkg/service"
)

const (
	maxStripeWebhookBodyBytes int64 = 1 << 20
	stripeSignatureHeader           = "Stripe-Signature"
)

// StripeWebhookService handles verified Stripe webhook payloads.
type StripeWebhookService interface {
	HandleStripeWebhook(ctx context.Context, payload []byte, signatureHeader string) error
}

// BillingService defines the billing operations required by BillingHandler.
type BillingService interface {
	StripeWebhookService
	GetSubscription(ctx context.Context, orgID string) (service.Subscription, error)
	ListPlans(ctx context.Context) ([]service.Plan, error)
	GetUsage(ctx context.Context, orgID string, periodStart, periodEnd time.Time) (service.UsageSummary, error)
	CreateCheckoutSession(ctx context.Context, req service.CreateCheckoutSessionRequest) (service.CheckoutSessionResult, error)
	CreateBillingPortalSession(ctx context.Context, req service.CreateBillingPortalSessionRequest) (service.BillingPortalSessionResult, error)
}

// BillingHandlerOption configures optional collaborators on BillingHandler.
type BillingHandlerOption func(*BillingHandler)

// WithQuotaEnforcer attaches the billing.QuotaEnforcer used by the
// internal-only CheckStartRun, CheckAddMember, and GetRetentionDays RPCs.
func WithQuotaEnforcer(enforcer billing.QuotaEnforcer) BillingHandlerOption {
	return func(h *BillingHandler) {
		h.quota = enforcer
	}
}

// BillingHandler implements billing.v1.BillingService over Connect-Go and
// exposes the Stripe HTTP webhook endpoint.
type BillingHandler struct {
	svc   BillingService
	quota billing.QuotaEnforcer
}

var (
	_ billingv1connect.BillingServiceHandler = (*BillingHandler)(nil)
	_ BillingService                         = (*service.BillingService)(nil)
)

// NewBillingHandler creates a BillingHandler backed by svc.
func NewBillingHandler(svc BillingService, opts ...BillingHandlerOption) *BillingHandler {
	h := &BillingHandler{svc: svc}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}

	return h
}

// GetSubscription returns the active or default subscription for the active org.
func (h *BillingHandler) GetSubscription(
	ctx context.Context,
	req *connect.Request[billingv1.GetSubscriptionRequest],
) (*connect.Response[billingv1.GetSubscriptionResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	sub, err := h.svc.GetSubscription(ctx, orgID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&billingv1.GetSubscriptionResponse{
		Subscription: subscriptionToProto(sub),
	}), nil
}

// ListPlans returns all configured billing plans.
func (h *BillingHandler) ListPlans(
	ctx context.Context,
	req *connect.Request[billingv1.ListPlansRequest],
) (*connect.Response[billingv1.ListPlansResponse], error) {
	if _, err := resolveTenantID(ctx, req.Msg.OrgId, ""); err != nil {
		return nil, err
	}

	plans, err := h.svc.ListPlans(ctx)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbPlans := make([]*billingv1.Plan, 0, len(plans))
	for _, plan := range plans {
		pbPlans = append(pbPlans, planToProto(plan))
	}

	return connect.NewResponse(&billingv1.ListPlansResponse{
		Plans: pbPlans,
	}), nil
}

// GetUsage returns metered usage totals for the active org over the requested
// or current billing period.
func (h *BillingHandler) GetUsage(
	ctx context.Context,
	req *connect.Request[billingv1.GetUsageRequest],
) (*connect.Response[billingv1.GetUsageResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	summary, err := h.svc.GetUsage(
		ctx,
		orgID,
		protoTimestampToTime(req.Msg.GetPeriodStart()),
		protoTimestampToTime(req.Msg.GetPeriodEnd()),
	)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbMetrics := make([]*billingv1.UsageMetric, 0, len(summary.Metrics))
	for _, m := range summary.Metrics {
		pbMetrics = append(pbMetrics, &billingv1.UsageMetric{
			Metric: m.Metric,
			Count:  m.Count,
			Limit:  m.Limit,
		})
	}

	return connect.NewResponse(&billingv1.GetUsageResponse{
		OrgId:              summary.OrgID,
		PeriodStart:        optionalTimestamp(summary.PeriodStart),
		PeriodEnd:          optionalTimestamp(summary.PeriodEnd),
		Metrics:            pbMetrics,
		ActionsIntercepted: summary.ActionsIntercepted,
		ActionLimit:        summary.ActionLimit,
		SnapshotBytes:      summary.SnapshotBytes,
	}), nil
}

// CreateCheckoutSession creates a Stripe Checkout session for the active org.
func (h *BillingHandler) CreateCheckoutSession(
	ctx context.Context,
	req *connect.Request[billingv1.CreateCheckoutSessionRequest],
) (*connect.Response[billingv1.CreateCheckoutSessionResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.CreateCheckoutSession(ctx, service.CreateCheckoutSessionRequest{
		OrgID:         orgID,
		PlanID:        req.Msg.GetPlanId(),
		SuccessURL:    req.Msg.GetSuccessUrl(),
		CancelURL:     req.Msg.GetCancelUrl(),
		CustomerEmail: req.Msg.CustomerEmail,
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&billingv1.CreateCheckoutSessionResponse{
		SessionId: result.SessionID,
		Url:       result.URL,
	}), nil
}

// CreateBillingPortalSession creates a Stripe Billing Portal session for the active org.
func (h *BillingHandler) CreateBillingPortalSession(
	ctx context.Context,
	req *connect.Request[billingv1.CreateBillingPortalSessionRequest],
) (*connect.Response[billingv1.CreateBillingPortalSessionResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	result, err := h.svc.CreateBillingPortalSession(ctx, service.CreateBillingPortalSessionRequest{
		OrgID:     orgID,
		ReturnURL: req.Msg.GetReturnUrl(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&billingv1.CreateBillingPortalSessionResponse{
		SessionId: result.SessionID,
		Url:       result.URL,
	}), nil
}

// CheckStartRun enforces monthly action quota for internal callers such as
// cmd/journal. It is protected by InternalAuthInterceptor and excluded from
// gateway DefaultRPCPolicies.
func (h *BillingHandler) CheckStartRun(
	ctx context.Context,
	req *connect.Request[billingv1.CheckStartRunRequest],
) (*connect.Response[billingv1.CheckStartRunResponse], error) {
	if h.quota == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("quota enforcer is not configured"))
	}

	orgID, err := requireInternalOrgID(ctx, req.Msg.GetOrgId())
	if err != nil {
		return nil, err
	}

	if err := h.quota.CheckStartRun(ctx, orgID); err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&billingv1.CheckStartRunResponse{}), nil
}

// CheckAddMember enforces organization member seat limits for internal callers
// such as cmd/auth. It is protected by InternalAuthInterceptor and excluded
// from gateway DefaultRPCPolicies.
func (h *BillingHandler) CheckAddMember(
	ctx context.Context,
	req *connect.Request[billingv1.CheckAddMemberRequest],
) (*connect.Response[billingv1.CheckAddMemberResponse], error) {
	if h.quota == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("quota enforcer is not configured"))
	}

	orgID, err := requireInternalOrgID(ctx, req.Msg.GetOrgId())
	if err != nil {
		return nil, err
	}

	if err := h.quota.CheckAddMember(ctx, orgID); err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&billingv1.CheckAddMemberResponse{}), nil
}

// GetRetentionDays returns the snapshot retention window (0 = forever) for an
// organization on behalf of internal callers. It is protected by
// InternalAuthInterceptor and excluded from gateway DefaultRPCPolicies.
func (h *BillingHandler) GetRetentionDays(
	ctx context.Context,
	req *connect.Request[billingv1.GetRetentionDaysRequest],
) (*connect.Response[billingv1.GetRetentionDaysResponse], error) {
	if h.quota == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("quota enforcer is not configured"))
	}

	orgID, err := requireInternalOrgID(ctx, req.Msg.GetOrgId())
	if err != nil {
		return nil, err
	}

	days, err := h.quota.RetentionDays(ctx, orgID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	clamped := max(0, min(days, math.MaxInt32))

	return connect.NewResponse(&billingv1.GetRetentionDaysResponse{
		RetentionDays: int32(clamped),
	}), nil
}

// requireInternalOrgID validates org_id for internal-only RPCs. It permits
// user-scoped forwarded principals that lack an active OrgID (such as
// AcceptInvitation), while still rejecting mismatches when an org-scoped
// principal is attached.
func requireInternalOrgID(ctx context.Context, rawOrgID string) (string, error) {
	orgID := strings.TrimSpace(rawOrgID)
	if orgID == "" {
		return "", connect.NewError(connect.CodeInvalidArgument, errors.New("org_id is required"))
	}

	if principal, ok := middleware.PrincipalFromContext(ctx); ok && principal.AuthMethod != middleware.AuthMethodDisabled {
		if principalOrg := strings.TrimSpace(principal.OrgID); principalOrg != "" && !strings.EqualFold(orgID, principalOrg) {
			return "", connect.NewError(connect.CodePermissionDenied, errors.New("requested tenant does not match authenticated organization"))
		}
	}

	return orgID, nil
}

// StripeWebhook handles POST /webhooks/stripe using the handler's service.
func (h *BillingHandler) StripeWebhook(w http.ResponseWriter, r *http.Request) {
	handleStripeWebhook(h.svc, w, r)
}

// StripeWebhook returns an http.HandlerFunc for POST /webhooks/stripe that
// bounds the raw request body size, verifies Stripe-Signature via svc, and
// processes events idempotently.
func StripeWebhook(svc StripeWebhookService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		handleStripeWebhook(svc, w, r)
	}
}

type stripeWebhookResponse struct {
	Received bool `json:"received"`
}

func handleStripeWebhook(svc StripeWebhookService, w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		respond.Error(ctx, w, http.StatusMethodNotAllowed, "method not allowed")

		return
	}

	if svc == nil {
		respond.Error(ctx, w, http.StatusServiceUnavailable, "billing webhook handler is not configured")

		return
	}

	body := http.MaxBytesReader(w, r.Body, maxStripeWebhookBodyBytes)
	defer func() { _ = body.Close() }()

	payload, err := io.ReadAll(body)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			respond.Error(ctx, w, http.StatusRequestEntityTooLarge, "webhook payload too large")

			return
		}
		respond.Error(ctx, w, http.StatusBadRequest, "failed to read webhook body")

		return
	}

	sigHeader := r.Header.Get(stripeSignatureHeader)
	if err := svc.HandleStripeWebhook(ctx, payload, sigHeader); err != nil {
		writeWebhookError(ctx, w, err)

		return
	}

	respond.JSON(ctx, w, http.StatusOK, stripeWebhookResponse{Received: true})
}

func writeWebhookError(ctx context.Context, w http.ResponseWriter, err error) {
	if appErr, ok := errors.AsType[*apperr.Error](err); ok {
		status := appErr.Status
		if status <= 0 {
			status = http.StatusInternalServerError
		}
		msg := strings.TrimSpace(appErr.Message)
		if status >= http.StatusInternalServerError {
			slog.ErrorContext(ctx, "stripe webhook failed", slog.Any("error", err))
			if status != http.StatusServiceUnavailable || msg == "" {
				msg = "internal error"
			}
		} else if msg == "" {
			msg = http.StatusText(status)
		}

		respond.Error(ctx, w, status, msg)

		return
	}

	switch {
	case errors.Is(err, apperr.ErrValidation):
		respond.Error(ctx, w, http.StatusBadRequest, apperr.ErrValidation.Error())
	case errors.Is(err, apperr.ErrUnauthorized):
		respond.Error(ctx, w, http.StatusUnauthorized, apperr.ErrUnauthorized.Error())
	case errors.Is(err, apperr.ErrNotFound):
		respond.Error(ctx, w, http.StatusNotFound, apperr.ErrNotFound.Error())
	case errors.Is(err, apperr.ErrConflict):
		respond.Error(ctx, w, http.StatusConflict, apperr.ErrConflict.Error())
	default:
		slog.ErrorContext(ctx, "stripe webhook failed", slog.Any("error", err))
		respond.Error(ctx, w, http.StatusInternalServerError, "internal error")
	}
}

func protoTimestampToTime(ts *timestamppb.Timestamp) time.Time {
	if ts == nil || !ts.IsValid() {
		return time.Time{}
	}

	return ts.AsTime().UTC()
}

func planToProto(plan service.Plan) *billingv1.Plan {
	return &billingv1.Plan{
		Id:                 plan.ID,
		Name:               plan.Name,
		StripePriceId:      cloneStringPtr(plan.StripePriceID),
		MonthlyActionLimit: plan.MonthlyActionLimit,
		RetentionDays:      plan.RetentionDays,
		MaxMembers:         plan.MaxMembers,
		AllowApprovals:     plan.AllowApprovals,
		AllowSso:           plan.AllowSSO,
		CreatedAt:          optionalTimestamp(plan.CreatedAt),
	}
}

func subscriptionToProto(sub service.Subscription) *billingv1.Subscription {
	return &billingv1.Subscription{
		OrgId:                sub.OrgID,
		StripeCustomerId:     cloneStringPtr(sub.StripeCustomerID),
		StripeSubscriptionId: cloneStringPtr(sub.StripeSubscriptionID),
		PlanId:               sub.PlanID,
		Status:               sub.Status,
		CurrentPeriodStart:   optionalTimestampPtr(sub.CurrentPeriodStart),
		CurrentPeriodEnd:     optionalTimestampPtr(sub.CurrentPeriodEnd),
		CancelAtPeriodEnd:    sub.CancelAtPeriodEnd,
		UpdatedAt:            optionalTimestamp(sub.UpdatedAt),
		Plan:                 planToProto(sub.Plan),
	}
}
