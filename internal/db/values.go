package db

import (
	"time"

	"github.com/google/uuid"
)

func optionalUUID(value *uuid.UUID) *uuid.UUID {
	if value != nil && *value == uuid.Nil {
		return nil
	}
	return value
}

func (p *Pool) nullableDBTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return p.dbTime(*value)
}
