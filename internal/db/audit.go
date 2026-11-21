package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	ErrAuditEventNotFound = errors.New("audit event not found")
	ErrAuditEventInvalid  = errors.New("invalid audit event")
)

// AuditEventRecord is the project-owned persistence representation of an
// administrative event. Details must already be selected by the audit
// service; this type intentionally has no request or credential fields.
type AuditEventRecord struct {
	ID            uuid.UUID
	EnvironmentID *uuid.UUID
	ActorKind     string
	ActorID       *uuid.UUID
	Action        string
	ResourceType  string
	ResourceID    *string
	ServerID      *uuid.UUID
	ZoneID        *string
	RRsetName     *string
	RRsetType     *string
	Status        string
	RequestID     string
	Details       json.RawMessage
	ErrorCode     *string
	CreatedAt     time.Time
	CompletedAt   *time.Time
}

// AuditEventFinalization fills unknown scope identifiers and merges outcome
// details when a started event becomes terminal.
type AuditEventFinalization struct {
	Status        string
	Details       json.RawMessage
	ErrorCode     *string
	CompletedAt   time.Time
	EnvironmentID *uuid.UUID
	ServerID      *uuid.UUID
	ZoneID        *string
	ResourceID    *string
}

// AuditEventFilter is deliberately finite. Callers cannot provide SQL or an
// arbitrary map of columns to filter on.
type AuditEventFilter struct {
	EnvironmentID *uuid.UUID
	ServerID      *uuid.UUID
	ActorID       *uuid.UUID
	ActorKind     string
	Action        string
	ResourceType  string
	Status        string
	ZoneID        string
	Query         string
	CreatedAfter  *time.Time
	CreatedBefore *time.Time
	BeforeTime    *time.Time
	BeforeID      *uuid.UUID
	Limit         int
}

func (p *Pool) CreateAuditEvent(ctx context.Context, event AuditEventRecord) (AuditEventRecord, error) {
	created, err := p.queries(ctx).CreateAuditEvent(ctx, sqlc.CreateAuditEventParams{
		ID:            uuidParam(event.ID),
		EnvironmentID: nullableUUID(event.EnvironmentID),
		ActorKind:     event.ActorKind,
		ActorID:       nullableUUID(event.ActorID),
		Action:        event.Action,
		ResourceType:  event.ResourceType,
		ResourceID:    nullableText(event.ResourceID),
		ServerID:      nullableUUID(event.ServerID),
		ZoneID:        nullableText(event.ZoneID),
		RrsetName:     nullableText(event.RRsetName),
		RrsetType:     nullableText(event.RRsetType),
		Status:        event.Status,
		RequestID:     event.RequestID,
		Details:       event.Details,
		ErrorCode:     nullableText(event.ErrorCode),
		CreatedAt:     timestamptz(event.CreatedAt),
		CompletedAt:   nullableTimestamptz(event.CompletedAt),
	})
	if err != nil {
		return AuditEventRecord{}, &Error{Operation: "create audit event", Kind: ErrQuery, cause: err}
	}
	return auditEventRecord(created), nil
}

func (p *Pool) FinalizeAuditEvent(ctx context.Context, id uuid.UUID, finalization AuditEventFinalization) (AuditEventRecord, error) {
	errorCodeValue := ""
	if finalization.ErrorCode != nil {
		errorCodeValue = *finalization.ErrorCode
	}
	updated, err := p.queries(ctx).FinalizeAuditEvent(ctx, sqlc.FinalizeAuditEventParams{
		ID: uuidParam(id), Status: finalization.Status, Details: finalization.Details,
		ErrorCode: errorCodeValue, CompletedAt: timestamptz(finalization.CompletedAt),
		EnvironmentID: nullableUUID(finalization.EnvironmentID), ServerID: nullableUUID(finalization.ServerID), ZoneID: nullableText(finalization.ZoneID),
		ResourceID: nullableText(finalization.ResourceID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return AuditEventRecord{}, ErrAuditEventNotFound
	}
	if err != nil {
		return AuditEventRecord{}, &Error{Operation: "finalize audit event", Kind: ErrQuery, cause: err}
	}
	return auditEventRecord(updated), nil
}

func (p *Pool) ListAuditEvents(ctx context.Context, filter AuditEventFilter) ([]AuditEventRecord, error) {
	limit := filter.Limit
	// The service requests one look-ahead row to determine next_cursor.
	if limit < 1 || limit > 101 {
		return nil, ErrAuditEventInvalid
	}
	var beforeID pgtype.UUID
	if filter.BeforeID != nil {
		beforeID = uuidParam(*filter.BeforeID)
	}
	rows, err := p.queries(ctx).ListAuditEvents(ctx, sqlc.ListAuditEventsParams{
		Column1: nullableUUID(filter.EnvironmentID), Column2: nullableUUID(filter.ServerID), Column3: nullableUUID(filter.ActorID),
		Column4: filter.Action, Column5: filter.ResourceType, Column6: filter.Status, Column7: filter.ZoneID, Column8: filter.Query,
		Column9: nullableTimestamptz(filter.CreatedAfter), Column10: nullableTimestamptz(filter.CreatedBefore), Column11: nullableTimestamptz(filter.BeforeTime), Column12: beforeID,
		Limit:    int32(limit), //nolint:gosec // the explicit bounds above prove this conversion is safe
		Column14: filter.ActorKind,
	})
	if err != nil {
		return nil, &Error{Operation: "list audit events", Kind: ErrQuery, cause: err}
	}
	result := make([]AuditEventRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, auditEventRecord(row))
	}
	return result, nil
}

func nullableUUID(value *uuid.UUID) pgtype.UUID {
	if value == nil || *value == uuid.Nil {
		return pgtype.UUID{}
	}
	return uuidParam(*value)
}

func auditEventRecord(event sqlc.IzenaAuditEvent) AuditEventRecord {
	return AuditEventRecord{
		ID: uuidFromParam(event.ID), EnvironmentID: uuidPointer(event.EnvironmentID), ActorKind: event.ActorKind, ActorID: uuidPointer(event.ActorID),
		Action: event.Action, ResourceType: event.ResourceType, ResourceID: nullableString(event.ResourceID), ServerID: uuidPointer(event.ServerID),
		ZoneID: nullableString(event.ZoneID), RRsetName: nullableString(event.RrsetName), RRsetType: nullableString(event.RrsetType), Status: event.Status,
		RequestID: event.RequestID, Details: append(json.RawMessage(nil), event.Details...), ErrorCode: nullableString(event.ErrorCode),
		CreatedAt: event.CreatedAt.Time, CompletedAt: nullableTime(event.CompletedAt),
	}
}

func uuidPointer(value pgtype.UUID) *uuid.UUID {
	if !value.Valid {
		return nil
	}
	result := uuidFromParam(value)
	return &result
}
