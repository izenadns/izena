package main

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

func (h apiHandler) ListSystemAuditEvents(ctx context.Context, request api.ListSystemAuditEventsRequestObject) (api.ListSystemAuditEventsResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	filter, err := systemAuditFilter(request.Params)
	if err != nil {
		return nil, problemError(400, "invalid_audit_filter", "The audit filter is invalid")
	}
	page, err := h.audits.ListSystem(ctx, principal, filter)
	if err != nil {
		return nil, listSystemAuditEventsError(err)
	}
	return api.ListSystemAuditEvents200JSONResponse(auditPage(page)), nil
}

func (h apiHandler) ListAuditEvents(ctx context.Context, request api.ListAuditEventsRequestObject) (api.ListAuditEventsResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	filter, err := auditFilter(request.Params)
	if err != nil {
		return nil, problemError(400, "invalid_audit_filter", "The audit filter is invalid")
	}
	page, err := h.audits.List(ctx, principal, uuid.UUID(request.EnvironmentId), filter)
	if err != nil {
		return nil, environmentAuditError(err)
	}
	return api.ListAuditEvents200JSONResponse(auditPage(page)), nil
}

func (h apiHandler) ListServerAuditEvents(ctx context.Context, request api.ListServerAuditEventsRequestObject) (api.ListServerAuditEventsResponseObject, error) {
	principal, ok := requestPrincipal(ctx)
	if !ok {
		return nil, problemError(401, "authentication_required", "Authentication required")
	}
	filter, err := serverAuditFilter(request.Params, auditUUIDPointer(uuid.UUID(request.ServerId)))
	if err != nil {
		return nil, problemError(400, "invalid_audit_filter", "The audit filter is invalid")
	}
	page, err := h.audits.List(ctx, principal, uuid.UUID(request.EnvironmentId), filter)
	if err != nil {
		return nil, environmentAuditError(err)
	}
	return api.ListServerAuditEvents200JSONResponse(auditPage(page)), nil
}

func auditFilter(params api.ListAuditEventsParams) (audit.Filter, error) {
	var serverID *uuid.UUID
	if params.ServerId != nil {
		value := uuid.UUID(*params.ServerId)
		if value == uuid.Nil {
			return audit.Filter{}, audit.ErrInvalidEvent
		}
		serverID = &value
	}
	return auditFilterValues(params.Limit, params.Cursor, params.Actor, params.ActorKind, params.Action, params.ResourceType, params.ZoneId, params.Status, params.From, params.To, params.Q, serverID)
}

func serverAuditFilter(params api.ListServerAuditEventsParams, serverID *uuid.UUID) (audit.Filter, error) {
	return auditFilterValues(params.Limit, params.Cursor, params.Actor, params.ActorKind, params.Action, params.ResourceType, params.ZoneId, params.Status, params.From, params.To, params.Q, serverID)
}

func systemAuditFilter(params api.ListSystemAuditEventsParams) (audit.Filter, error) {
	var serverID *uuid.UUID
	if params.ServerId != nil {
		value := uuid.UUID(*params.ServerId)
		serverID = &value
	}
	return auditFilterValues(params.Limit, params.Cursor, params.Actor, params.ActorKind, params.Action, params.ResourceType, params.ZoneId, params.Status, params.From, params.To, params.Q, serverID)
}

func auditFilterValues(limit *api.AuditLimit, cursor *api.AuditCursor, actor *api.AuditActor, actorKind *api.AuditActorKind, action *api.AuditAction, resourceType *api.AuditResourceType, zoneID *api.AuditZoneID, status *api.AuditStatus, from *api.AuditFrom, to *api.AuditTo, query *api.AuditSearch, serverID *uuid.UUID) (audit.Filter, error) {
	filter := audit.Filter{ServerID: serverID}
	if limit != nil {
		filter.Limit = int(*limit)
	}
	if cursor != nil {
		filter.Cursor = string(*cursor)
	}
	if actor != nil {
		value := uuid.UUID(*actor)
		if value == uuid.Nil {
			return audit.Filter{}, audit.ErrInvalidEvent
		}
		filter.ActorID = &value
	}
	if actorKind != nil {
		filter.ActorKind = string(*actorKind)
	}
	if action != nil {
		filter.Action = string(*action)
	}
	if resourceType != nil {
		filter.ResourceType = string(*resourceType)
	}
	if zoneID != nil {
		filter.ZoneID = string(*zoneID)
	}
	if status != nil {
		filter.Status = string(*status)
	}
	if query != nil {
		filter.Query = string(*query)
	}
	if from != nil {
		value := time.Time(*from)
		filter.CreatedAfter = &value
	}
	if to != nil {
		value := time.Time(*to)
		filter.CreatedBefore = &value
	}
	if filter.CreatedAfter != nil && filter.CreatedBefore != nil && !filter.CreatedAfter.Before(*filter.CreatedBefore) {
		return audit.Filter{}, audit.ErrInvalidEvent
	}
	return filter, nil
}

func auditPage(page audit.Page) api.AuditPage {
	items := make([]api.AuditEvent, 0, len(page.Items))
	for _, event := range page.Items {
		details := map[string]string(event.Details)
		items = append(items, api.AuditEvent{
			Id: openapi_types.UUID(event.ID), EnvironmentId: event.EnvironmentID, ActorKind: api.AuditEventActorKind(event.ActorKind), ActorId: event.ActorID,
			Action: api.AuditAction(event.Action), ResourceType: event.ResourceType, ResourceId: optionalStringPointer(event.ResourceID), ServerId: event.ServerID,
			EnvironmentName: optionalStringPointer(event.Details["environment_name"]),
			ActorName:       optionalStringPointer(event.Details["actor_name"]), ActorEmail: optionalStringPointer(event.Details["actor_email"]),
			ServerName: optionalStringPointer(event.Details["server_name"]), ServerSlug: optionalStringPointer(event.Details["server_slug"]),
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
	converted := openapi_types.UUID(value)
	return &converted
}

func auditUUIDPointer(value uuid.UUID) *uuid.UUID { return &value }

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
