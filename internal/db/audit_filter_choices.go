package db

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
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
	filter.Filter.BeforeID, filter.Filter.BeforeTime = nil, nil
	var choices []AuditFilterChoiceRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	switch filter.Dimension {
	case "actor":
		choices, err = p.auditActorChoices(ctx, dbConn, filter)
	case "server":
		choices, err = p.auditServerChoices(ctx, dbConn, filter)
	default:
		choices, err = p.auditLiteralChoices(ctx, dbConn, filter)
	}
	if err != nil {
		return nil, queryError("list audit filter choices", err)
	}
	return choices, nil
}

func (p *Pool) auditActorChoices(ctx context.Context, dbConn bun.IDB, arg AuditFilterChoiceFilter) ([]AuditFilterChoiceRecord, error) {
	scope := arg.Filter
	scope.ActorKind, scope.ActorID = "", nil
	query := p.auditQuery(dbConn, scope).Distinct().Column("actor_kind", "actor_id").
		Order("actor_kind", "actor_id").Limit(int64(arg.Limit))
	if arg.AfterValue != "" {
		kind, value, hasID := strings.Cut(arg.AfterValue, ":")
		if key, err := uuid.Parse(value); hasID && err == nil {
			query.Where("actor_kind > ? OR (actor_kind = ? AND actor_id > ?)", kind, kind, key)
		} else {
			query.Where("actor_kind > ?", kind)
		}
	}
	snapshot := p.auditChoiceSnapshot(dbConn, scope.EnvironmentID, scope.Scope, "actor_name", "actor_email").
		Where("actor_kind = choices.actor_kind AND actor_id = choices.actor_id")
	var identities []struct {
		ActorKind string
		ActorID   *uuid.UUID
		Details   json.RawMessage
	}
	err := dbConn.NewSelect().With("choices", query).Table("choices").
		Column("actor_kind", "actor_id").
		ColumnExpr("(?) AS details", snapshot).
		Order("actor_kind", "actor_id").Scan(ctx, &identities)
	if err != nil {
		return nil, err
	}
	result := make([]AuditFilterChoiceRecord, 0, len(identities))
	for _, identity := range identities {
		row := AuditFilterChoiceRecord{Value: identity.ActorKind}
		if identity.ActorID != nil {
			row.Value += ":" + identity.ActorID.String()
		}
		var details map[string]json.RawMessage
		_ = json.Unmarshal(identity.Details, &details)
		row.Name = auditChoiceLabel(details["actor_name"])
		row.Email = auditChoiceLabel(details["actor_email"])
		result = append(result, row)
	}
	return result, nil
}

func (p *Pool) auditLiteralChoices(ctx context.Context, dbConn bun.IDB, arg AuditFilterChoiceFilter) ([]AuditFilterChoiceRecord, error) {
	field := "status"
	if arg.Dimension == "action" {
		field = "action"
		arg.Filter.Action = ""
	} else {
		arg.Filter.Status = ""
	}
	var values []string
	err := p.auditQuery(dbConn, arg.Filter).Where("? > ?", bun.Ident(field), arg.AfterValue).
		Distinct().Column(field).Order(field).Limit(int64(arg.Limit)).Scan(ctx, &values)
	if err != nil {
		return nil, err
	}
	result := make([]AuditFilterChoiceRecord, 0, len(values))
	for _, value := range values {
		result = append(result, AuditFilterChoiceRecord{Value: value})
	}
	return result, nil
}

func (p *Pool) auditServerChoices(ctx context.Context, dbConn bun.IDB, arg AuditFilterChoiceFilter) ([]AuditFilterChoiceRecord, error) {
	scope := arg.Filter
	scope.ServerID = nil
	query := p.auditQuery(dbConn, scope).Where("server_id IS NOT NULL")
	if key, err := uuid.Parse(arg.AfterValue); err == nil {
		query.Where("server_id > ?", key)
	}
	query.Distinct().Column("server_id").Order("server_id").Limit(int64(arg.Limit))
	snapshot := p.auditChoiceSnapshot(dbConn, scope.EnvironmentID, scope.Scope, "server_name").
		Where("server_id = choices.server_id")
	var servers []struct {
		ServerID uuid.UUID
		Details  json.RawMessage
	}
	err := dbConn.NewSelect().With("choices", query).Table("choices").
		Column("server_id").ColumnExpr("(?) AS details", snapshot).Order("server_id").Scan(ctx, &servers)
	if err != nil {
		return nil, err
	}
	result := make([]AuditFilterChoiceRecord, 0, len(servers))
	for _, server := range servers {
		var details map[string]json.RawMessage
		_ = json.Unmarshal(server.Details, &details)
		result = append(result, AuditFilterChoiceRecord{Value: server.ServerID.String(), Name: auditChoiceLabel(details["server_name"])})
	}
	return result, nil
}

// Select the newest usable snapshot within the authorized scope for each choice.
func (p *Pool) auditChoiceSnapshot(dbConn bun.IDB, environmentID *uuid.UUID, scope EnvironmentTargets, keys ...string) *bun.SelectQuery {
	// The Unicode White_Space set used by strings.TrimSpace.
	const whitespace = "\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
	query := p.auditQuery(dbConn, AuditEventFilter{EnvironmentID: environmentID, Scope: scope})
	return query.Column("details").Order("created_at DESC", "id DESC").Limit(1).
		WhereGroup(" AND ", func(group *bun.SelectQuery) *bun.SelectQuery {
			for _, key := range keys {
				value := bun.SafeQuery("(details ->> ?)", key)
				isString := bun.SafeQuery("jsonb_typeof(details -> ?) = 'string'", key)
				if p.engine == engineSQLite {
					isString = bun.SafeQuery("json_type(details, ?) = 'text'", "$."+key)
				}
				group.WhereOr("? AND trim(?, ?) <> '' AND length(?) <= 512 AND ? NOT LIKE ? AND ? NOT LIKE ?",
					isString, value, whitespace, value, value, "%\n%", value, "%\r%")
			}
			return group
		})
}

func auditChoiceLabel(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value) == "" ||
		utf8.RuneCountInString(value) > 512 || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	return value
}
