package db

import (
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/schema"
)

type sqliteExpressions struct{}

const sqliteAdmissionClock = bun.Safe("CAST(unixepoch('subsec') * 1000000 AS INTEGER)")

func (sqliteExpressions) statementTime() bun.Safe    { return sqliteAdmissionClock }
func (sqliteExpressions) dbTime(value time.Time) any { return value.UnixMicro() }
func (sqliteExpressions) binaryCollation() bun.Ident { return "BINARY" }
func (sqliteExpressions) clockMicros() bun.Safe      { return sqliteAdmissionClock }

func (sqliteExpressions) admissionWindowEnd() bun.Safe {
	return "(" + sqliteAdmissionClock + " / 60000000 + 1) * 60000000"
}

func (sqliteExpressions) admissionCleanupCutoff() bun.Safe {
	return sqliteAdmissionClock + " - 120000000"
}

func (sqliteExpressions) auditDayExpression() string {
	return "strftime('%Y-%m-%d', created_at / 1000000, 'unixepoch')"
}

func (sqliteExpressions) jsonTextCheck(key string) schema.QueryWithArgs {
	return bun.SafeQuery("json_type(details, ?) = 'text'", "$."+key)
}

func (sqliteExpressions) searchExpression(joined, search string, args []any) (string, []any) {
	return "instr(izena_lower(" + joined + "), ?) > 0", append(args, search)
}
