package census

import (
	"context"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

func (f testStore) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	if f.env != id {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	return db.EnvironmentRecord{ID: id}, nil
}

func (testStore) RequestZoneRefresh(context.Context, uuid.UUID, []uuid.UUID) error {
	return nil
}
