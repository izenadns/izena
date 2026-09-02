package db

import (
	"context"

	"github.com/izenadns/izena/internal/db/sqlc"
)

type AuditFilterChoiceFilter struct {
	Filter     AuditEventFilter
	Dimension  string
	AfterValue string
	Limit      int
}

type AuditFilterChoiceRecord struct {
	Value string
	Name  string
	Email string
}

func (p *Pool) ListAuditFilterChoices(ctx context.Context, filter AuditFilterChoiceFilter) ([]AuditFilterChoiceRecord, error) {
	if filter.Limit < 1 || filter.Limit > 101 || filter.Dimension != "actor" && filter.Dimension != "action" && filter.Dimension != "server" && filter.Dimension != "status" {
		return nil, ErrAuditEventInvalid
	}
	contextual := filter.Filter
	limit := int32(filter.Limit) //nolint:gosec // bounded to 101 above
	if filter.Dimension == "action" || filter.Dimension == "status" {
		values, err := p.queries(ctx).ListAuditLiteralFilterChoices(ctx, sqlc.ListAuditLiteralFilterChoicesParams{
			Dimension: filter.Dimension, EnvironmentID: nullableUUID(contextual.EnvironmentID), ServerID: nullableUUID(contextual.ServerID),
			ActorID: nullableUUID(contextual.ActorID), ActorKind: contextual.ActorKind,
			Action: contextual.Action, ResourceType: contextual.ResourceType, Status: contextual.Status,
			ZoneID: contextual.ZoneID, Query: contextual.Query, CreatedAfter: nullableTimestamptz(contextual.CreatedAfter), CreatedBefore: nullableTimestamptz(contextual.CreatedBefore),
			AfterValue: filter.AfterValue, ChoiceLimit: limit,
		})
		if err != nil {
			return nil, &Error{Operation: "list audit filter choices", Kind: ErrQuery, cause: err}
		}
		result := make([]AuditFilterChoiceRecord, 0, len(values))
		for _, value := range values {
			result = append(result, AuditFilterChoiceRecord{Value: value})
		}
		return result, nil
	}
	if filter.Dimension == "server" {
		rows, err := p.queries(ctx).ListAuditServerFilterChoices(ctx, sqlc.ListAuditServerFilterChoicesParams{
			EnvironmentID: nullableUUID(contextual.EnvironmentID),
			ActorID:       nullableUUID(contextual.ActorID), ActorKind: contextual.ActorKind,
			Action: contextual.Action, ResourceType: contextual.ResourceType, Status: contextual.Status,
			ZoneID: contextual.ZoneID, Query: contextual.Query,
			CreatedAfter: nullableTimestamptz(contextual.CreatedAfter), CreatedBefore: nullableTimestamptz(contextual.CreatedBefore),
			AfterValue: filter.AfterValue, ChoiceLimit: limit,
		})
		if err != nil {
			return nil, &Error{Operation: "list audit filter choices", Kind: ErrQuery, cause: err}
		}
		result := make([]AuditFilterChoiceRecord, 0, len(rows))
		for _, row := range rows {
			result = append(result, AuditFilterChoiceRecord{Value: row.Value, Name: row.Name})
		}
		return result, nil
	}
	rows, err := p.queries(ctx).ListAuditActorFilterChoices(ctx, sqlc.ListAuditActorFilterChoicesParams{
		EnvironmentID: nullableUUID(contextual.EnvironmentID), ServerID: nullableUUID(contextual.ServerID),
		Action: contextual.Action, ResourceType: contextual.ResourceType, Status: contextual.Status,
		ZoneID: contextual.ZoneID, Query: contextual.Query,
		CreatedAfter: nullableTimestamptz(contextual.CreatedAfter), CreatedBefore: nullableTimestamptz(contextual.CreatedBefore),
		AfterValue: filter.AfterValue, ChoiceLimit: limit,
	})
	if err != nil {
		return nil, &Error{Operation: "list audit filter choices", Kind: ErrQuery, cause: err}
	}
	result := make([]AuditFilterChoiceRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, AuditFilterChoiceRecord{Value: row.Value, Name: row.Name, Email: row.Email})
	}
	return result, nil
}
