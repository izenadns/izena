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
	if filter.Limit < 1 || filter.Limit > 101 || filter.Dimension != "actor" && filter.Dimension != "action" && filter.Dimension != "parent" && filter.Dimension != "status" {
		return nil, ErrAuditEventInvalid
	}
	filter.Filter.BeforeID, filter.Filter.BeforeTime = nil, nil
	var choices []AuditFilterChoiceRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	switch filter.Dimension {
	case "actor", "parent":
		choices, err = p.auditIdentityChoices(ctx, dbConn, filter)
	default:
		choices, err = p.auditLiteralChoices(ctx, dbConn, filter)
	}
	if err != nil {
		return nil, queryError("list audit filter choices", err)
	}
	return choices, nil
}

func (p *Pool) auditIdentityChoices(ctx context.Context, queries bun.IDB, arg AuditFilterChoiceFilter) ([]AuditFilterChoiceRecord, error) {
	filter := arg.Filter
	var names []string
	if arg.Dimension == "actor" {
		filter.ActorKind, filter.ActorID = "", nil
		names = []string{"actor_name", "actor_email"}
	} else {
		filter.Parent = nil
		names = []string{"parent_name"}
	}
	kind, id := bun.Ident(arg.Dimension+"_kind"), bun.Ident(arg.Dimension+"_id")
	choices := p.auditQuery(queries, filter).Distinct().ColumnExpr("? AS kind, ? AS id", kind, id).
		Where("? IS NOT NULL", kind).Order("kind", "id").Limit(int64(arg.Limit))
	if arg.AfterValue != "" {
		after, value, hasID := strings.Cut(arg.AfterValue, ":")
		if key, err := uuid.Parse(value); hasID && err == nil {
			choices.Where("? > ? OR (? = ? AND ? > ?)", kind, after, kind, after, id, key)
		} else {
			choices.Where("? > ?", kind, after)
		}
	}
	snapshot := p.auditChoiceSnapshot(queries, filter.EnvironmentID, filter.Scope, names...).
		Where("? = choices.kind AND ? = choices.id", kind, id)
	var rows []struct {
		Kind    string
		ID      *uuid.UUID
		Details json.RawMessage
	}
	err := queries.NewSelect().With("choices", choices).Table("choices").
		Column("kind", "id").ColumnExpr("(?) AS details", snapshot).Order("kind", "id").Scan(ctx, &rows)
	if err != nil {
		return nil, err
	}
	result := make([]AuditFilterChoiceRecord, 0, len(rows))
	for _, identity := range rows {
		row := AuditFilterChoiceRecord{Value: identity.Kind}
		if identity.ID != nil {
			row.Value += ":" + identity.ID.String()
		}
		var details map[string]json.RawMessage
		_ = json.Unmarshal(identity.Details, &details)
		row.Name = auditChoiceLabel(details[names[0]])
		if arg.Dimension == "actor" {
			row.Email = auditChoiceLabel(details["actor_email"])
		}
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

// Select the newest usable snapshot within the authorized scope for each choice.
func (p *Pool) auditChoiceSnapshot(dbConn bun.IDB, environmentID *uuid.UUID, scope EnvironmentTargets, keys ...string) *bun.SelectQuery {
	// The Unicode White_Space set used by strings.TrimSpace.
	const whitespace = "\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
	query := p.auditQuery(dbConn, AuditEventFilter{EnvironmentID: environmentID, Scope: scope})
	return query.Column("details").Order("created_at DESC", "id DESC").Limit(1).
		WhereGroup(" AND ", func(group *bun.SelectQuery) *bun.SelectQuery {
			for _, key := range keys {
				value := bun.SafeQuery("(details ->> ?)", key)
				group.WhereOr("? AND trim(?, ?) <> '' AND length(?) <= 512 AND ? NOT LIKE ? AND ? NOT LIKE ?",
					p.jsonTextCheck(key), value, whitespace, value, value, "%\n%", value, "%\r%")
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
