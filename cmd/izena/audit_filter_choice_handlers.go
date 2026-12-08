package main

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
)

func (h apiHandler) ListEnvironmentAuditFilterChoices(ctx context.Context, request api.ListEnvironmentAuditFilterChoicesRequestObject) (api.ListEnvironmentAuditFilterChoicesResponseObject, error) {
	environmentID := uuid.UUID(request.EnvironmentId)
	page, err := h.readAuditFilterChoices(ctx, &environmentID, request.Params)
	if err != nil {
		return nil, auditChoiceProblem(err)
	}
	return api.ListEnvironmentAuditFilterChoices200JSONResponse(auditChoicePage(page)), nil
}

func (h apiHandler) ListSystemAuditFilterChoices(ctx context.Context, request api.ListSystemAuditFilterChoicesRequestObject) (api.ListSystemAuditFilterChoicesResponseObject, error) {
	page, err := h.readAuditFilterChoices(ctx, nil, api.ListEnvironmentAuditFilterChoicesParams(request.Params))
	if err != nil {
		return nil, auditChoiceProblem(err)
	}
	return api.ListSystemAuditFilterChoices200JSONResponse(auditChoicePage(page)), nil
}

// readAuditFilterChoices shares event reads' principal and scope checks.
func (h apiHandler) readAuditFilterChoices(ctx context.Context, environmentID *uuid.UUID, params api.ListEnvironmentAuditFilterChoicesParams) (audit.FilterChoicePage, error) {
	principal, _ := requestPrincipal(ctx)
	var serverID *uuid.UUID
	if params.ServerId != nil {
		value := uuid.UUID(*params.ServerId)
		if value == uuid.Nil {
			return audit.FilterChoicePage{}, audit.ErrInvalidEvent
		}
		serverID = &value
	}
	contextual, err := auditFilterValues(nil, nil, params.Actor, params.ActorKind, params.Action, params.ResourceType, params.ZoneId, params.Status, params.From, params.To, params.Q, serverID)
	if err != nil {
		return audit.FilterChoicePage{}, err
	}
	filter := audit.ChoiceFilter{Dimension: audit.ChoiceDimension(params.Dimension), Filter: contextual}
	if params.Limit != nil {
		filter.Limit = int(*params.Limit)
	}
	if params.Cursor != nil {
		filter.Cursor = string(*params.Cursor)
	}
	if environmentID == nil {
		return h.audits.SystemFilterChoices(ctx, principal, filter)
	}
	return h.audits.FilterChoices(ctx, principal, *environmentID, filter)
}

func auditChoicePage(page audit.FilterChoicePage) api.AuditFilterChoicePage {
	items := make([]api.AuditFilterChoice, 0, len(page.Items))
	for _, item := range page.Items {
		items = append(items, api.AuditFilterChoice{Value: item.Value, Label: item.Label})
	}
	return api.AuditFilterChoicePage{Items: items, NextCursor: optionalStringPointer(page.NextCursor)}
}

func auditChoiceProblem(err error) error {
	if errors.Is(err, session.ErrUnauthenticated) {
		return problemError(401, "authentication_required", "Authentication required")
	}
	return environmentAuditError(err)
}
