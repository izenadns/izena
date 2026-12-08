package db

import (
	"cmp"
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
// service. This type has no request body or credential fields.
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

// ApplyFinalization merges the outcome into a started event without changing
// any identifiers captured when the operation began.
func (event *AuditEventRecord) ApplyFinalization(finalization AuditEventFinalization) error {
	var details, extra map[string]json.RawMessage
	if err := json.Unmarshal(event.Details, &details); err != nil {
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
	event.Status, event.ErrorCode = finalization.Status, errorCode
	event.CompletedAt, event.Details = &finalization.CompletedAt, encoded
	event.EnvironmentID = cmp.Or(event.EnvironmentID, optionalUUID(finalization.EnvironmentID))
	event.ServerID = cmp.Or(event.ServerID, optionalUUID(finalization.ServerID))
	event.ZoneID = cmp.Or(event.ZoneID, finalization.ZoneID)
	event.ResourceID = cmp.Or(event.ResourceID, finalization.ResourceID)
	return nil
}

// AuditEventFilter is deliberately finite. Callers cannot provide SQL or an
// arbitrary map of columns to filter on.
type AuditEventFilter struct {
	EnvironmentID *uuid.UUID
	Scope         EnvironmentTargets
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

// AuditEventCount is one group of stored administrative events.
type AuditEventCount struct {
	EnvironmentID *uuid.UUID `bun:"environment_id"`
	Action        string     `bun:"action"`
	ResourceType  string     `bun:"resource_type"`
	Status        string     `bun:"status"`
	Count         int64      `bun:"count"`
}

// DailyAuditEventCount groups stored administrative events by scope, resource type, UTC day, and status.
type DailyAuditEventCount struct {
	EnvironmentID *uuid.UUID `bun:"environment_id"`
	ServerID      *uuid.UUID `bun:"server_id"`
	ZoneID        *string    `bun:"zone_id"`
	ResourceType  string     `bun:"resource_type"`
	Day           string     `bun:"day"`
	Status        string     `bun:"status"`
	Count         int64      `bun:"count"`
}

// CountAuditEvents groups the audit log. The census publishes these counts;
// it does not retain event details.
func (p *Pool) CountAuditEvents(ctx context.Context) ([]AuditEventCount, error) {
	rows := make([]AuditEventCount, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*AuditEventRecord)(nil)).
		Column("environment_id", "action", "resource_type", "status").
		ColumnExpr("COUNT(*) AS count").
		Group("environment_id", "action", "resource_type", "status").
		Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("count audit events", err)
	}
	return rows, nil
}

// CountDailyAuditEvents groups recent administrative events by UTC calendar day
// and status for the platform census.
func (p *Pool) CountDailyAuditEvents(ctx context.Context, since time.Time) ([]DailyAuditEventCount, error) {
	rows := make([]DailyAuditEventCount, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	dayExpr := "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
	if p.engine == engineSQLite {
		dayExpr = "strftime('%Y-%m-%d', created_at / 1000000, 'unixepoch')"
	}
	err = dbConn.NewSelect().Model((*AuditEventRecord)(nil)).
		Column("environment_id", "server_id", "zone_id", "resource_type", "status").
		ColumnExpr(dayExpr+" AS day").
		ColumnExpr("COUNT(*) AS count").
		Where("environment_id IS NOT NULL").
		Where("environment_id IN (SELECT id FROM environments)").
		Where("action <> 'server.test'").
		Where("created_at >= ?", p.dbTime(since)).
		GroupExpr("environment_id, server_id, zone_id, resource_type, "+dayExpr+", status").
		Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("count daily audit events", err)
	}
	return rows, nil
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

		if err := record.ApplyFinalization(finalization); err != nil {
			return err
		}
		return q.NewUpdate().Model(&record).Where("id = ?", id).
			Column("status", "completed_at", "details", "error_code", "environment_id", "server_id", "zone_id", "resource_id").
			Value("completed_at", "?", p.dbTime(*record.CompletedAt)).
			Value("details", "?", string(record.Details)).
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

// Stored event times are whole microseconds. Both ends of [from, to)
// advance to the first representable instant at or after the filter.
func auditTimeBound(value time.Time) time.Time {
	return value.Add(time.Microsecond - time.Nanosecond).Truncate(time.Microsecond)
}

func (p *Pool) auditQuery(queries bun.IDB, filter AuditEventFilter) *bun.SelectQuery {
	query := queries.NewSelect().Model((*AuditEventRecord)(nil))
	if id := optionalUUID(filter.EnvironmentID); id != nil {
		query.Where("environment_id = ?", id)
	}
	if filter.Scope != nil {
		// Scoped readers need a live registration. Whole-environment
		// readers retain the history of removed servers.
		query.Where("server_id IN (SELECT id FROM servers WHERE environment_id = ?)", filter.EnvironmentID)
		var servers []uuid.UUID
		var zones [][2]any
		for server, selected := range filter.Scope {
			if selected == nil {
				servers = append(servers, server)
			}
			for zone, include := range selected {
				if include {
					zones = append(zones, [2]any{server, zone})
				}
			}
		}
		// Each pair stays together even for large scopes. An empty
		// server list renders as IN (NULL), matching no events.
		query.WhereGroup(" AND ", func(group *bun.SelectQuery) *bun.SelectQuery {
			group.Where("server_id IN (?)", bun.List(servers))
			if len(zones) > 0 {
				group.WhereOr("(server_id, zone_id) IN ?", bun.Tuple(zones))
			}
			return group
		})
	}
	if id := optionalUUID(filter.ServerID); id != nil {
		query.Where("server_id = ?", id)
	}
	if filter.ActorID != nil {
		query.Where("actor_id = ?", *filter.ActorID)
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
		query.Where("created_at >= ?", p.dbTime(auditTimeBound(*filter.CreatedAfter)))
	}
	if filter.CreatedBefore != nil {
		query.Where("created_at < ?", p.dbTime(auditTimeBound(*filter.CreatedBefore)))
	}
	if filter.BeforeTime != nil {
		before := p.dbTime(*filter.BeforeTime)
		query.Where("created_at < ? OR (created_at = ? AND id < ?)", before, before, filter.BeforeID)
	}
	return p.containsText(query, filter.Query, "action", "resource_type", "resource_id", "zone_id", "rrset_name", "rrset_type", "details")
}
