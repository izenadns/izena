package authz

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	"github.com/openfga/openfga/assets"
	openfgaserver "github.com/openfga/openfga/pkg/server"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/pressly/goose/v3"
)

// Replacing a full group can remove and add maxGroupMembers members
// in one atomic write. Keep the datastore budget aligned with that contract.
const maxAtomicRelationshipWrites = 2 * maxGroupMembers

var (
	ErrInvalidDatabaseURL = errors.New("invalid authorization database URL")
	ErrMigration          = errors.New("authorization storage migration failed")
	ErrUnavailable        = errors.New("authorization storage is unavailable")
)

// Storage owns the embedded OpenFGA server and datastore. OpenFGA's types are
// intentionally kept behind this package boundary; application code consumes
// the typed adapter in adapter.go instead of the upstream API.
type Storage struct {
	server *openfgaserver.Server
	store  storage.OpenFGADatastore

	closeOnce sync.Once
}

func applyMigrations(ctx context.Context, database *sql.DB, dialect goose.Dialect, directory string) error {
	migrations, err := fs.Sub(assets.EmbedMigrations, directory)
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(
		dialect,
		database,
		migrations,
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return err
	}
	_, err = provider.Up(ctx)
	return err
}

func newStorage(datastore storage.OpenFGADatastore, ctx context.Context) (*Storage, error) {
	if datastore == nil {
		return nil, ErrUnavailable
	}
	backend, err := openfgaserver.NewServerWithOpts(
		openfgaserver.WithDatastore(datastore),
		openfgaserver.WithContext(ctx),
		openfgaserver.WithContextPropagationToDatastore(true),
		// Complete discovery is bounded by the caller's context.
		openfgaserver.WithListObjectsMaxResults(0),
		openfgaserver.WithListObjectsDeadline(0),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize server", ErrUnavailable)
	}
	return &Storage{server: backend, store: datastore}, nil
}

// Ready reports whether the embedded datastore is ready for authorization
// traffic. A false result is never treated as ready by callers.
func (s *Storage) Ready(ctx context.Context) (bool, error) {
	if s == nil || s.server == nil {
		return false, ErrUnavailable
	}
	ready, err := s.server.IsReady(ctx)
	if err != nil {
		return false, fmt.Errorf("%w", ErrUnavailable)
	}
	return ready, nil
}

// close releases the embedded server once.
func (s *Storage) close() {
	if s != nil && s.server != nil {
		s.closeOnce.Do(s.server.Close)
	}
}
