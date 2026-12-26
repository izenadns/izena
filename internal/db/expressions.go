package db

import (
	"context"
	"strings"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/schema"
)

// These expressions use the engine's time representation, collation and JSON syntax.
type sqlExpressions interface {
	statementTime() bun.Safe
	clockMicros() bun.Safe
	admissionWindowEnd() bun.Safe
	admissionCleanupCutoff() bun.Safe
	binaryCollation() bun.Ident
	searchExpression(string, string, []any) (string, []any)
	auditDayExpression() string
	jsonTextCheck(string) schema.QueryWithArgs
	dbTime(time.Time) any
}

func (p *Pool) DatabaseTime(ctx context.Context) (time.Time, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return time.Time{}, err
	}
	var now int64
	if err := queries.NewSelect().ColumnExpr("?", p.clockMicros()).Scan(ctx, &now); err != nil {
		return time.Time{}, queryError("read database clock", err)
	}
	return time.UnixMicro(now).UTC(), nil
}

func (p *Pool) matchAny(query *bun.SelectQuery, search string, columns ...string) *bun.SelectQuery {
	if search == "" {
		return query
	}
	return query.WhereGroup(" AND ", func(group *bun.SelectQuery) *bun.SelectQuery {
		for _, column := range columns {
			expr, args := p.textMatch(search, column)
			group.WhereOr(expr, args...)
		}
		return group
	})
}

func (p *Pool) containsText(query *bun.SelectQuery, search string, columns ...string) *bun.SelectQuery {
	if search == "" {
		return query
	}
	expr, args := p.textMatch(search, columns...)
	return query.Where(expr, args...)
}

func (p *Pool) textMatch(search string, columns ...string) (string, []any) {
	search = strings.ToLower(search)
	args := make([]any, 0, len(columns)+3)
	joined := "concat_ws(' '"
	for _, column := range columns {
		joined += ", ?"
		args = append(args, bun.Ident(column))
	}
	joined += ")"
	return p.searchExpression(joined, search, args)
}
