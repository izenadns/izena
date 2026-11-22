package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

var (
	ErrAuditEventNotFound = errors.New("audit event not found")
	ErrAuditEventInvalid  = errors.New("invalid audit event")
)

// AuditEventRecord is the project-owned persistence representation of an
// administrative event. Details must already be selected by the audit
// service; this type intentionally has no request or credential fields.
type AuditEventRecord struct {
	bun.BaseModel `bun:"table:audit_events"`

	ID            uuid.UUID
	EnvironmentID *uuid.UUID
	ActorKind     string
	ActorID       *uuid.UUID
	Action        string
	ResourceType  string
	ResourceID    *string
	ServerID      *uuid.UUID
	ZoneID        *string
	RRsetName     *string `bun:"rrset_name"`
	RRsetType     *string `bun:"rrset_type"`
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
	event.EnvironmentID = optionalUUID(event.EnvironmentID)
	event.ActorID = optionalUUID(event.ActorID)
	event.ServerID = optionalUUID(event.ServerID)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return AuditEventRecord{}, err
	}
	err = dbConn.NewInsert().Model(&event).
		Value("created_at", "?", p.dbTime(event.CreatedAt)).
		Value("completed_at", "?", p.nullableDBTime(event.CompletedAt)).
		Returning("?Columns").Scan(ctx)
	if err != nil {
		return AuditEventRecord{}, queryError("create audit event", err)
	}
	return event, nil
}

func (p *Pool) FinalizeAuditEvent(ctx context.Context, id uuid.UUID, finalization AuditEventFinalization) (AuditEventRecord, error) {
	var record AuditEventRecord
	err := p.inTransaction(ctx, func(ctx context.Context) error {
		q, err := p.queries(ctx)
		if err != nil {
			return err
		}
		lookup := q.NewSelect().Model(&record).Where("id = ? AND status = 'started'", id)
		if p.engine == enginePostgres {
			lookup.For("UPDATE")
		}
		if err := lookup.Scan(ctx); err != nil {
			return err
		}

		var details, extra map[string]json.RawMessage
		if err := json.Unmarshal(record.Details, &details); err != nil {
			return err
		}
		if details == nil {
			details = make(map[string]json.RawMessage)
		}
		if finalization.Details != nil {
			if err := json.Unmarshal(finalization.Details, &extra); err != nil {
				return err
			}
			maps.Copy(details, extra)
		}
		encoded, err := json.Marshal(details)
		if err != nil {
			return err
		}
		errorCode := finalization.ErrorCode
		if errorCode != nil && *errorCode == "" {
			errorCode = nil
		}
		return q.NewUpdate().Model(&record).Where("id = ?", id).
			Set("status = ?", finalization.Status).
			Set("completed_at = ?", p.dbTime(finalization.CompletedAt)).
			Set("details = ?", string(encoded)).
			Set("error_code = ?", errorCode).
			Set("environment_id = coalesce(environment_id, ?)", optionalUUID(finalization.EnvironmentID)).
			Set("server_id = coalesce(server_id, ?)", optionalUUID(finalization.ServerID)).
			Set("zone_id = coalesce(zone_id, ?)", finalization.ZoneID).
			Set("resource_id = coalesce(resource_id, ?)", finalization.ResourceID).
			Returning("?Columns").Scan(ctx)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return AuditEventRecord{}, ErrAuditEventNotFound
	}
	if err != nil {
		return AuditEventRecord{}, queryError("finalize audit event", err)
	}
	return record, nil
}

func (p *Pool) ListAuditEvents(ctx context.Context, filter AuditEventFilter) ([]AuditEventRecord, error) {
	// The service requests one look-ahead row to determine next_cursor.
	if filter.Limit < 1 || filter.Limit > 101 {
		return nil, ErrAuditEventInvalid
	}
	rows := make([]AuditEventRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = p.auditQuery(dbConn, filter).Order("created_at DESC", "id DESC").Limit(int64(filter.Limit)).Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("list audit events", err)
	}
	return rows, nil
}

func (p *Pool) auditQuery(queries bun.IDB, filter AuditEventFilter) *bun.SelectQuery {
	query := queries.NewSelect().Model((*AuditEventRecord)(nil))
	if id := optionalUUID(filter.EnvironmentID); id != nil {
		query.Where("environment_id = ?", id)
	}
	if id := optionalUUID(filter.ServerID); id != nil {
		query.Where("server_id = ?", id)
	}
	if id := optionalUUID(filter.ActorID); id != nil {
		query.Where("actor_id = ?", id)
	}
	if filter.ActorKind != "" {
		query.Where("actor_kind = ?", filter.ActorKind)
	}
	if filter.Action != "" {
		query.Where("action = ?", filter.Action)
	}
	if filter.ResourceType != "" {
		query.Where("resource_type = ?", filter.ResourceType)
	}
	if filter.Status != "" {
		query.Where("status = ?", filter.Status)
	}
	if filter.ZoneID != "" {
		query.Where("zone_id = ?", filter.ZoneID)
	}
	if filter.CreatedAfter != nil {
		query.Where("created_at >= ?", p.dbTime(*filter.CreatedAfter))
	}
	if filter.CreatedBefore != nil {
		query.Where("created_at < ?", p.dbTime(*filter.CreatedBefore))
	}
	if filter.BeforeTime != nil {
		before := p.dbTime(*filter.BeforeTime)
		query.Where("created_at < ? OR (created_at = ? AND id < ?)", before, before, optionalValue(filter.BeforeID))
	}
	return p.containsText(query, filter.Query, "action", "resource_type", "resource_id", "zone_id", "rrset_name", "rrset_type", "details")
}
