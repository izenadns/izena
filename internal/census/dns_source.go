package census

import (
	"context"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

// Source reads only the server registrations in the authorized scope.
type Source interface {
	readEnvironment(context.Context, uuid.UUID, db.EnvironmentTargets, int) (Snapshot, error)
}

type DirectoryStore interface {
	EnvironmentLookup
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	RequestZoneRefresh(context.Context, uuid.UUID, []uuid.UUID) error
}

// DirectoryService extends the authorized activity view with DNS inventory and refresh.
type DirectoryService struct {
	*Service
	directory DirectoryStore
	locker    locking.Locker
}

func NewDirectoryService(source Source, store DirectoryStore, authorizer Authorizer, paths authz.EnvironmentPathLister, locker locking.Locker) (*DirectoryService, error) {
	if source == nil || locker == nil {
		return nil, ErrUnavailable
	}
	service, err := NewService(store, authorizer, paths, source.readEnvironment)
	if err != nil {
		return nil, err
	}
	service.project = summarizeScopedEnvironment
	return &DirectoryService{Service: service, directory: store, locker: locker}, nil
}
