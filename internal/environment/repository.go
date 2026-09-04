package environment

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

var ErrInvalidEnvironment = errors.New("invalid environment")

// EnvironmentRepository is the project-owned environment persistence port.
type EnvironmentRepository interface {
	CountEnvironments(context.Context) (int64, error)
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	CreateEnvironment(context.Context, db.EnvironmentRecord) (db.EnvironmentRecord, error)
}

// Store is the persistence boundary for environment administration.
type Store interface {
	EnvironmentRepository
	ListEnvironments(context.Context, string, []uuid.UUID, int, int) ([]db.EnvironmentRecord, int64, error)
	UpdateEnvironment(context.Context, db.EnvironmentRecord) (db.EnvironmentRecord, error)
	DeleteEnvironment(context.Context, uuid.UUID) error
	EnvironmentHasServers(context.Context, uuid.UUID) (bool, error)
}
