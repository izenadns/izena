package db

import (
	"errors"
	"time"

	"github.com/google/uuid"
)

func isUniqueViolation(err error) bool { return errors.Is(err, ErrUnique) }

func storageTime(value time.Time) time.Time { return value.UTC().Truncate(time.Microsecond) }

func optionalValue[T any](value *T) T {
	if value != nil {
		return *value
	}
	var zero T
	return zero
}

func optionalUUID(value *uuid.UUID) *uuid.UUID {
	if value != nil && *value == uuid.Nil {
		return nil
	}
	return value
}

func (p *Pool) dbTime(value time.Time) any {
	value = storageTime(value)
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
