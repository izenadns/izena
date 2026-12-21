package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) ListSystemAuditEvents(ctx context.Context, request api.ListSystemAuditEventsRequestObject) (api.ListSystemAuditEventsResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	filter, err := auditFilter(api.ListAuditEventsParams(request.Params))
	if err != nil {
		return nil, listSystemAuditEventsError(err)
	}
	page, err := h.audits.ListSystem(ctx, principal, filter)
	if err != nil {
		return nil, listSystemAuditEventsError(err)
	}
	return api.ListSystemAuditEvents200JSONResponse(auditPage(page)), nil
}

func (h apiHandler) ListAuditEvents(ctx context.Context, request api.ListAuditEventsRequestObject) (api.ListAuditEventsResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	filter, err := auditFilter(request.Params)
	if err != nil {
		return nil, environmentAuditError(err)
	}
	page, err := h.audits.List(ctx, principal, uuid.UUID(request.EnvironmentId), filter)
	if err != nil {
		return nil, environmentAuditError(err)
	}
	return api.ListAuditEvents200JSONResponse(auditPage(page)), nil
}

func (h apiHandler) ListServerAuditEvents(ctx context.Context, request api.ListServerAuditEventsRequestObject) (api.ListServerAuditEventsResponseObject, error) {
	principal, _ := requestPrincipal(ctx)
	serverID := uuid.UUID(request.ServerId)
	params := request.Params
	filter, err := auditFilter(api.ListAuditEventsParams{
		Actor: params.Actor, ActorKind: params.ActorKind, Action: params.Action,
		ServerId: &serverID, ZoneId: params.ZoneId, ResourceType: params.ResourceType,
		Status: params.Status, Q: params.Q, From: params.From, To: params.To,
		Limit: params.Limit, Cursor: params.Cursor,
	})
	if err != nil {
		return nil, environmentAuditError(err)
	}
	page, err := h.audits.ListServer(ctx, principal, uuid.UUID(request.EnvironmentId), serverID, filter)
	if err != nil {
		return nil, environmentAuditError(err)
	}
	return api.ListServerAuditEvents200JSONResponse(auditPage(page)), nil
}

func auditFilter(params api.ListAuditEventsParams) (audit.Filter, error) {
	if params.Actor != nil && *params.Actor == uuid.Nil || params.ServerId != nil && *params.ServerId == uuid.Nil {
		return audit.Filter{}, audit.ErrInvalidEvent
	}
	if params.From != nil && params.To != nil && !params.From.Before(*params.To) {
		return audit.Filter{}, audit.ErrInvalidEvent
	}
	return audit.Filter{
		ActorID: params.Actor, ActorKind: stringValue(params.ActorKind),
		ServerID: params.ServerId, ZoneID: stringValue(params.ZoneId),
		Action: stringValue(params.Action), ResourceType: stringValue(params.ResourceType),
		Status: stringValue(params.Status), Query: stringValue(params.Q),
		CreatedAfter: params.From, CreatedBefore: params.To,
		Limit: intValue(params.Limit), Cursor: stringValue(params.Cursor),
	}, nil
}

func auditPage(page audit.Page) api.AuditPage {
	items := make([]api.AuditEvent, 0, len(page.Items))
	for _, event := range page.Items {
		details := map[string]string(event.Details)
		items = append(items, api.AuditEvent{
			Id: event.ID, ActorKind: api.AuditEventActorKind(event.ActorKind), ActorId: event.ActorID,
			Action: string(event.Action), ResourceType: event.ResourceType, ResourceId: optionalStringPointer(event.ResourceID),
			EnvironmentId: event.EnvironmentID, ServerId: event.ServerID,
			EnvironmentName: optionalStringPointer(event.Details["environment_name"]),
			ActorName:       optionalStringPointer(event.Details["actor_name"]), ActorEmail: optionalStringPointer(event.Details["actor_email"]),
			ServerName:       optionalStringPointer(event.Details["server_name"]),
			ServiceAccountId: auditDetailUUID(event.Details, "service_account_id"), ServiceAccountName: optionalStringPointer(event.Details["service_account_name"]), UserId: auditDetailUUID(event.Details, "user_id"),
			UserName: optionalStringPointer(event.Details["user_name"]), UserEmail: optionalStringPointer(event.Details["user_email"]),
			ResourceName: optionalStringPointer(event.Details["resource_name"]),
			ZoneId:       optionalStringPointer(event.ZoneID),
			RrsetName:    optionalStringPointer(event.RRsetName), RrsetType: optionalStringPointer(event.RRsetType), Status: api.AuditEventStatus(event.Status), RequestId: event.RequestID,
			Details: details, ErrorCode: optionalStringPointer(event.ErrorCode), CreatedAt: event.CreatedAt, CompletedAt: event.CompletedAt,
		})
	}
	return api.AuditPage{Items: items, NextCursor: optionalStringPointer(page.NextCursor)}
}

func auditDetailUUID(details audit.Details, key string) *openapi_types.UUID {
	value, err := uuid.Parse(details[key])
	if err != nil || value == uuid.Nil {
		return nil
	}
	return &value
}

func environmentAuditError(err error) error {
	switch {
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view audit events")
	case errors.Is(err, authz.ErrNotFound):
		return problemError(404, "environment_not_found", "Environment not found")
	case errors.Is(err, audit.ErrInvalidCursor), errors.Is(err, audit.ErrInvalidEvent):
		return problemError(400, "invalid_audit_filter", "The audit filter is invalid")
	default:
		return problemError(503, "audit_service_unavailable", "Audit service is temporarily unavailable")
	}
}

func listSystemAuditEventsError(err error) error {
	switch {
	case errors.Is(err, authz.ErrForbidden):
		return problemError(403, "forbidden", "You are not allowed to view system audit events")
	case errors.Is(err, audit.ErrInvalidCursor), errors.Is(err, audit.ErrInvalidEvent):
		return problemError(400, "invalid_audit_filter", "The audit filter is invalid")
	default:
		return problemError(503, "audit_service_unavailable", "Audit service is temporarily unavailable")
	}
}
