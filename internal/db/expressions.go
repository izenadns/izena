package db

import (
	"context"
	"strings"
	"time"
	"unicode"

	"github.com/uptrace/bun"
)

func (p *Pool) clockMicros() bun.Safe {
	if p.engine == engineSQLite {
		return sqliteAdmissionClock
	}
	return "CAST(EXTRACT(EPOCH FROM " + p.statementTime() + ") * 1000000 AS bigint)"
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

func (p *Pool) binaryCollation() bun.Ident {
	if p.engine == enginePostgres {
		return bun.Ident("C")
	}
	return bun.Ident("BINARY")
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
	if p.engine == engineSQLite {
		return "instr(izena_lower(" + joined + "), ?) > 0", append(args, search)
	}
	from, to := searchLowercaseMapping(search)
	return `strpos(translate(` + joined + `, ?, ?) COLLATE "C", ?) > 0`, append(args, from, to, search)
}

// PostgreSQL's lower depends on the database locale. Use the same simple
// Unicode lowercase mapping as SQLite's izena_lower.
var searchLowercaseVariants = func() map[rune]string {
	variants := make(map[rune]string)
	for _, caseRange := range unicode.CaseRanges {
		for char := rune(caseRange.Lo); char <= rune(caseRange.Hi); char++ {
			if lower := unicode.ToLower(char); lower != char {
				variants[lower] += string(char)
			}
		}
	}
	return variants
}()

func searchLowercaseMapping(search string) (string, string) {
	var from, to strings.Builder
	for _, lower := range search {
		// Only runes that lowercase to part of the search term can affect a match.
		variants := searchLowercaseVariants[lower]
		if variants == "" || strings.ContainsRune(to.String(), lower) {
			continue
		}
		for _, char := range variants {
			from.WriteRune(char)
			to.WriteRune(lower)
		}
	}
	return from.String(), to.String()
}
