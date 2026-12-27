package environment

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

var ErrInvalidEnvironment = errors.New("invalid environment")

// Store is the persistence boundary for environment administration.
type Store interface {
	CreateEnvironment(context.Context, db.EnvironmentRecord) (db.EnvironmentRecord, error)
	ListEnvironments(context.Context, string, []uuid.UUID, []db.ResourceRegistration, int, int) ([]db.EnvironmentRecord, int64, error)
	UpdateEnvironment(context.Context, db.EnvironmentRecord) (db.EnvironmentRecord, error)
	DeleteEnvironment(context.Context, uuid.UUID) error
}
