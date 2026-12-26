package db

import (
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

func optionalUUID(value *uuid.UUID) *uuid.UUID {
	if value != nil && *value == uuid.Nil {
		return nil
	}
	return value
}

func (p *Pool) statementTime() bun.Safe {
	if p.engine == engineSQLite {
		return sqliteAdmissionClock
	}
	return "statement_timestamp()"
}

func (p *Pool) dbTime(value time.Time) any {
	value = value.UTC().Truncate(time.Microsecond)
	if p.engine == engineSQLite {
		return value.UnixMicro()
	}
	return value
}

func (p *Pool) nullableDBTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return p.dbTime(*value)
}
