package db

import (
	"strings"
	"time"
	"unicode"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/schema"
)

type postgresExpressions struct{}

func (postgresExpressions) statementTime() bun.Safe    { return "statement_timestamp()" }
func (postgresExpressions) dbTime(value time.Time) any { return value.UTC().Truncate(time.Microsecond) }
func (postgresExpressions) binaryCollation() bun.Ident { return "C" }

func (p postgresExpressions) clockMicros() bun.Safe {
	return "CAST(EXTRACT(EPOCH FROM " + p.statementTime() + ") * 1000000 AS bigint)"
}

func (p postgresExpressions) admissionWindowEnd() bun.Safe {
	return "date_trunc('minute', " + p.statementTime() + ", 'UTC') + interval '1 minute'"
}

func (p postgresExpressions) admissionCleanupCutoff() bun.Safe {
	return p.statementTime() + " - interval '2 minutes'"
}

func (postgresExpressions) auditDayExpression() string {
	return "to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD')"
}

func (postgresExpressions) jsonTextCheck(key string) schema.QueryWithArgs {
	return bun.SafeQuery("jsonb_typeof(details -> ?) = 'string'", key)
}

func (postgresExpressions) searchExpression(joined, search string, args []any) (string, []any) {
	from, to := searchLowercaseMapping(search)
	return `strpos(translate(` + joined + `, ?, ?) COLLATE "C", ?) > 0`, append(args, from, to, search)
}

// PostgreSQL's lower depends on the database locale. Apply Go's Unicode
// lowercase mapping consistently across installations.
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
