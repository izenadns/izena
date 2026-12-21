package main

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
)

func (h apiHandler) ListEnvironmentAuditFilterChoices(ctx context.Context, request api.ListEnvironmentAuditFilterChoicesRequestObject) (api.ListEnvironmentAuditFilterChoicesResponseObject, error) {
	environmentID := uuid.UUID(request.EnvironmentId)
	page, err := h.readAuditFilterChoices(ctx, &environmentID, request.Params)
	if err != nil {
		return nil, environmentAuditError(err)
	}
	return api.ListEnvironmentAuditFilterChoices200JSONResponse(auditChoicePage(page)), nil
}

func (h apiHandler) ListSystemAuditFilterChoices(ctx context.Context, request api.ListSystemAuditFilterChoicesRequestObject) (api.ListSystemAuditFilterChoicesResponseObject, error) {
	page, err := h.readAuditFilterChoices(ctx, nil, api.ListEnvironmentAuditFilterChoicesParams(request.Params))
	if err != nil {
		return nil, listSystemAuditEventsError(err)
	}
	return api.ListSystemAuditFilterChoices200JSONResponse(auditChoicePage(page)), nil
}

// readAuditFilterChoices shares event reads' principal and scope checks.
func (h apiHandler) readAuditFilterChoices(ctx context.Context, environmentID *uuid.UUID, params api.ListEnvironmentAuditFilterChoicesParams) (audit.FilterChoicePage, error) {
	principal, _ := requestPrincipal(ctx)
	// Choices use the same event filters but have their own cursor and page size.
	contextual, err := auditFilter(api.ListAuditEventsParams{
		Actor: params.Actor, ActorKind: params.ActorKind, Action: params.Action,
		ServerId: params.ServerId, ZoneId: params.ZoneId, ResourceType: params.ResourceType,
		Status: params.Status, Q: params.Q, From: params.From, To: params.To,
	})
	if err != nil {
		return audit.FilterChoicePage{}, err
	}
	filter := audit.ChoiceFilter{
		Dimension: audit.ChoiceDimension(params.Dimension), Filter: contextual,
		Limit: intValue(params.Limit), Cursor: stringValue(params.Cursor),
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
