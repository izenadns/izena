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
	Parent        *ParentRef `bun:"embed:parent_"`
	ItemID        *string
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
	Parent        *ParentRef
	ItemID        *string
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
	event.Parent = cmp.Or(event.Parent, finalization.Parent)
	event.ItemID = cmp.Or(event.ItemID, finalization.ItemID)
	event.ResourceID = cmp.Or(event.ResourceID, finalization.ResourceID)
	return nil
}

// AuditEventFilter is deliberately finite. Callers cannot provide SQL or an
// arbitrary map of columns to filter on.
type AuditEventFilter struct {
	EnvironmentID *uuid.UUID
	Scope         EnvironmentTargets
	Parent        *ParentRef
	ActorID       *uuid.UUID
	ActorKind     string
	Action        string
	ResourceType  string
	Status        string
	ItemID        string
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

// DailyAuditEventCount is aggregated only after applying the caller's scope.
type DailyAuditEventCount struct {
	ResourceType string `bun:"resource_type"`
	Day          string `bun:"day"`
	Status       string `bun:"status"`
	Count        int64  `bun:"count"`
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

func (p *Pool) dailyAuditEvents(ctx context.Context, environmentID uuid.UUID, scope EnvironmentTargets, since, until time.Time) ([]DailyAuditEventCount, error) {
	rows := make([]DailyAuditEventCount, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	dayExpr := p.auditDayExpression()
	query := p.auditQuery(dbConn, AuditEventFilter{EnvironmentID: &environmentID, Scope: scope, CreatedAfter: &since, CreatedBefore: &until}).
		Column("resource_type", "status").
		ColumnExpr(dayExpr + " AS day").
		ColumnExpr("COUNT(*) AS count").
		Where("environment_id IN (SELECT id FROM environments)").
		GroupExpr("resource_type, " + dayExpr + ", status")
	if len(excludedActivityActions) != 0 {
		query.Where("action NOT IN (?)", bun.List(excludedActivityActions))
	}
	if err := query.Scan(ctx, &rows); err != nil {
		return nil, queryError("count daily audit events", err)
	}
	return rows, nil
}

// AuditParent records display data only while the resource is registered.
type AuditParent struct {
	EnvironmentID uuid.UUID
	Name          string
	Detail        string
}

func (p *Pool) AuditParent(ctx context.Context, parent ParentRef) (AuditParent, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return AuditParent{}, err
	}
	parents := p.resourceParentQuery(queries)
	query := queries.NewSelect().TableExpr("(?) AS parents", parents).Column("environment_id", "name")
	if column := p.resources.auditColumn; column != "" {
		parents.ColumnExpr("? AS detail", bun.Ident(column))
		query.Column("detail")
	}
	var record AuditParent
	err = query.Where("kind = ? AND id = ?", parent.Kind, parent.ID).Scan(ctx, &record)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditParent{}, nil
	}
	if err != nil {
		return AuditParent{}, queryError("read parent for audit", err)
	}
	return record, nil
}

func (p *Pool) CreateAuditEvent(ctx context.Context, event AuditEventRecord) (AuditEventRecord, error) {
	event.EnvironmentID = optionalUUID(event.EnvironmentID)
	event.ActorID = optionalUUID(event.ActorID)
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
	err := p.InTransaction(ctx, func(ctx context.Context) error {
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
			Column("status", "completed_at", "details", "error_code", "environment_id", "parent_kind", "parent_id", "item_id", "resource_id").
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
		// A scoped read needs a live parent at query time. Unrestricted readers
		// retain history after a resource has been detached.
		live := queries.NewSelect().TableExpr("(?) AS parents", p.resourceParentQuery(queries)).Column("kind", "id", "environment_id")
		query.Where("(parent_kind, parent_id, environment_id) IN (?)", live)
		var parents [][2]any
		var items [][3]any
		for parent, selected := range filter.Scope {
			if selected == nil {
				parents = append(parents, [2]any{parent.Kind, parent.ID})
			}
			for item, include := range selected {
				if include {
					items = append(items, [3]any{parent.Kind, parent.ID, item})
				}
			}
		}
		if len(parents) == 0 && len(items) == 0 {
			query.Where("FALSE")
		}
		query.WhereGroup(" AND ", func(group *bun.SelectQuery) *bun.SelectQuery {
			if len(parents) > 0 {
				group.Where("(parent_kind, parent_id) IN ?", bun.Tuple(parents))
			}
			if len(items) > 0 {
				group.WhereOr("(parent_kind, parent_id, item_id) IN ?", bun.Tuple(items))
			}
			return group
		})
	}
	if parent := filter.Parent; parent != nil {
		query.Where("parent_kind = ? AND parent_id = ?", parent.Kind, parent.ID)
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
	if filter.ItemID != "" {
		query.Where("item_id = ?", filter.ItemID)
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
	return p.containsText(query, filter.Query, "action", "resource_type", "resource_id", "item_id", "details")
}
