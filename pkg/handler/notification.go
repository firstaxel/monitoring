package handler

import (
	"context"

	"connectrpc.com/connect"

	notificationv1 "github.com/firstaxel/monitoring/gen/notification/v1"
	"github.com/firstaxel/monitoring/gen/notification/v1/notificationv1connect"
	"github.com/firstaxel/monitoring/pkg/service"
)

// NotificationService defines the notification channel, alert rule, delivery,
// and test notification operations required by NotificationHandler.
type NotificationService interface {
	CreateChannel(ctx context.Context, req service.CreateChannelRequest) (service.NotificationChannel, error)
	ListChannels(ctx context.Context, orgID string) ([]service.NotificationChannel, error)
	DeleteChannel(ctx context.Context, orgID, channelID string) error
	CreateAlertRule(ctx context.Context, req service.CreateAlertRuleRequest) (service.AlertRule, error)
	ListAlertRules(ctx context.Context, orgID string) ([]service.AlertRule, error)
	DeleteAlertRule(ctx context.Context, orgID, ruleID string) error
	ListDeliveries(ctx context.Context, req service.ListDeliveriesRequest) ([]service.NotificationDelivery, error)
	SendTestNotification(ctx context.Context, req service.SendTestNotificationRequest) (service.NotificationDelivery, error)
}

// NotificationHandler implements notification.v1.NotificationService over Connect-Go.
type NotificationHandler struct {
	svc NotificationService
}

var (
	_ notificationv1connect.NotificationServiceHandler = (*NotificationHandler)(nil)
	_ NotificationService                              = (*service.NotificationService)(nil)
)

// NewNotificationHandler creates a NotificationHandler backed by svc.
func NewNotificationHandler(svc NotificationService) *NotificationHandler {
	return &NotificationHandler{svc: svc}
}

// CreateChannel creates an encrypted notification channel for the active org.
func (h *NotificationHandler) CreateChannel(
	ctx context.Context,
	req *connect.Request[notificationv1.CreateChannelRequest],
) (*connect.Response[notificationv1.CreateChannelResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	channel, err := h.svc.CreateChannel(ctx, service.CreateChannelRequest{
		OrgID:      orgID,
		Kind:       req.Msg.GetKind(),
		Name:       req.Msg.GetName(),
		ConfigJSON: req.Msg.GetConfigJson(),
		Enabled:    req.Msg.Enabled,
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&notificationv1.CreateChannelResponse{
		Channel: notificationChannelToProto(channel),
	}), nil
}

// ListChannels returns redacted notification channel metadata for the active org.
func (h *NotificationHandler) ListChannels(
	ctx context.Context,
	req *connect.Request[notificationv1.ListChannelsRequest],
) (*connect.Response[notificationv1.ListChannelsResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	channels, err := h.svc.ListChannels(ctx, orgID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbChannels := make([]*notificationv1.NotificationChannel, 0, len(channels))
	for _, ch := range channels {
		pbChannels = append(pbChannels, notificationChannelToProto(ch))
	}

	return connect.NewResponse(&notificationv1.ListChannelsResponse{
		Channels: pbChannels,
	}), nil
}

// DeleteChannel deletes a notification channel belonging to the active org.
func (h *NotificationHandler) DeleteChannel(
	ctx context.Context,
	req *connect.Request[notificationv1.DeleteChannelRequest],
) (*connect.Response[notificationv1.DeleteChannelResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	if err := h.svc.DeleteChannel(ctx, orgID, req.Msg.GetChannelId()); err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&notificationv1.DeleteChannelResponse{}), nil
}

// CreateAlertRule creates an event alert rule bound to an org's channel.
func (h *NotificationHandler) CreateAlertRule(
	ctx context.Context,
	req *connect.Request[notificationv1.CreateAlertRuleRequest],
) (*connect.Response[notificationv1.CreateAlertRuleResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	rule, err := h.svc.CreateAlertRule(ctx, service.CreateAlertRuleRequest{
		OrgID:       orgID,
		ChannelID:   req.Msg.GetChannelId(),
		EventType:   req.Msg.GetEventType(),
		ToolPattern: req.Msg.ToolPattern,
		Enabled:     req.Msg.Enabled,
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&notificationv1.CreateAlertRuleResponse{
		Rule: alertRuleToProto(rule),
	}), nil
}

// ListAlertRules returns all alert rules belonging to the active org.
func (h *NotificationHandler) ListAlertRules(
	ctx context.Context,
	req *connect.Request[notificationv1.ListAlertRulesRequest],
) (*connect.Response[notificationv1.ListAlertRulesResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	rules, err := h.svc.ListAlertRules(ctx, orgID)
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbRules := make([]*notificationv1.AlertRule, 0, len(rules))
	for _, rule := range rules {
		pbRules = append(pbRules, alertRuleToProto(rule))
	}

	return connect.NewResponse(&notificationv1.ListAlertRulesResponse{
		Rules: pbRules,
	}), nil
}

// DeleteAlertRule deletes an alert rule belonging to the active org.
func (h *NotificationHandler) DeleteAlertRule(
	ctx context.Context,
	req *connect.Request[notificationv1.DeleteAlertRuleRequest],
) (*connect.Response[notificationv1.DeleteAlertRuleResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	if err := h.svc.DeleteAlertRule(ctx, orgID, req.Msg.GetRuleId()); err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&notificationv1.DeleteAlertRuleResponse{}), nil
}

// ListDeliveries returns notification delivery history for the active org.
func (h *NotificationHandler) ListDeliveries(
	ctx context.Context,
	req *connect.Request[notificationv1.ListDeliveriesRequest],
) (*connect.Response[notificationv1.ListDeliveriesResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	deliveries, err := h.svc.ListDeliveries(ctx, service.ListDeliveriesRequest{
		OrgID:     orgID,
		ChannelID: req.Msg.GetChannelId(),
		Status:    req.Msg.GetStatus(),
		Limit:     req.Msg.GetLimit(),
		Offset:    req.Msg.GetOffset(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	pbDeliveries := make([]*notificationv1.NotificationDelivery, 0, len(deliveries))
	for _, d := range deliveries {
		pbDeliveries = append(pbDeliveries, notificationDeliveryToProto(d))
	}

	return connect.NewResponse(&notificationv1.ListDeliveriesResponse{
		Deliveries: pbDeliveries,
	}), nil
}

// SendTestNotification enqueues a test notification for the specified channel.
func (h *NotificationHandler) SendTestNotification(
	ctx context.Context,
	req *connect.Request[notificationv1.SendTestNotificationRequest],
) (*connect.Response[notificationv1.SendTestNotificationResponse], error) {
	orgID, err := requireOrgID(ctx, req.Msg.OrgId)
	if err != nil {
		return nil, err
	}

	delivery, err := h.svc.SendTestNotification(ctx, service.SendTestNotificationRequest{
		OrgID:     orgID,
		ChannelID: req.Msg.GetChannelId(),
		Message:   req.Msg.GetMessage(),
	})
	if err != nil {
		return nil, toConnectError(ctx, err)
	}

	return connect.NewResponse(&notificationv1.SendTestNotificationResponse{
		Delivery: notificationDeliveryToProto(delivery),
	}), nil
}

func notificationChannelToProto(ch service.NotificationChannel) *notificationv1.NotificationChannel {
	return &notificationv1.NotificationChannel{
		Id:               ch.ID,
		OrgId:            ch.OrgID,
		Kind:             ch.Kind,
		Name:             ch.Name,
		Enabled:          ch.Enabled,
		TargetSummary:    ch.TargetSummary,
		HasSigningSecret: ch.HasSigningSecret,
		CreatedAt:        optionalTimestamp(ch.CreatedAt),
	}
}

func alertRuleToProto(rule service.AlertRule) *notificationv1.AlertRule {
	return &notificationv1.AlertRule{
		Id:          rule.ID,
		OrgId:       rule.OrgID,
		ChannelId:   rule.ChannelID,
		EventType:   rule.EventType,
		ToolPattern: rule.ToolPattern,
		Enabled:     rule.Enabled,
		CreatedAt:   optionalTimestamp(rule.CreatedAt),
	}
}

func notificationDeliveryToProto(d service.NotificationDelivery) *notificationv1.NotificationDelivery {
	return &notificationv1.NotificationDelivery{
		Id:          d.ID,
		OrgId:       d.OrgID,
		ChannelId:   d.ChannelID,
		EventId:     d.EventID,
		Status:      d.Status,
		Attempts:    d.Attempts,
		LastError:   cloneStringPtr(d.LastError),
		CreatedAt:   optionalTimestamp(d.CreatedAt),
		DeliveredAt: optionalTimestampPtr(d.DeliveredAt),
	}
}
