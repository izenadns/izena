package authz

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/assets"
	openfgaserver "github.com/openfga/openfga/pkg/server"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/pressly/goose/v3"
)

// OpenFGA bounds concurrent checks and batches SQL statements within a write.
const maxEmbeddedRequestItems = 1<<31 - 1

var (
	ErrInvalidDatabaseURL = errors.New("invalid authorization database URL")
	ErrMigration          = errors.New("authorization storage migration failed")
	ErrUnavailable        = errors.New("authorization storage is unavailable")
)

func applyMigrations(ctx context.Context, database *sql.DB, dialect goose.Dialect, directory string) error {
	// Callers supply OpenFGA's embedded directory constants. If no files are
	// available, Goose rejects the migration set.
	migrations, _ := fs.Sub(assets.EmbedMigrations, directory)
	provider, err := goose.NewProvider(dialect, database, migrations, goose.WithDisableGlobalRegistry(true))
	if err == nil {
		_, err = provider.Up(ctx)
	}
	return err
}

func newStorage(datastore storage.OpenFGADatastore) (*RelationshipAdapter, error) {
	backend, err := openfgaserver.NewServerWithOpts(
		openfgaserver.WithDatastore(membershipStore{datastore}),
		openfgaserver.WithContextPropagationToDatastore(true),
		// Complete discovery is bounded by the caller's context.
		openfgaserver.WithListObjectsMaxResults(0),
		openfgaserver.WithListObjectsDeadline(0),
		openfgaserver.WithMaxChecksPerBatchCheck(maxEmbeddedRequestItems),
	)
	if err != nil {
		datastore.Close()
		return nil, ErrUnavailable
	}
	return &RelationshipAdapter{server: backend, datastore: datastore}, nil
}

// OpenFGA merges the ordered local and directory membership streams. A
// streaming SQL cursor can hold the last connection while the merge waits
// for the head of the other stream. Consume each user's memberships before
// returning it to the merge. Nothing is retained between checks.
type membershipStore struct {
	storage.OpenFGADatastore
}

func (s membershipStore) ReadStartingWithUser(ctx context.Context, store string, filter storage.ReadStartingWithUserFilter, opts storage.ReadStartingWithUserOptions) (storage.TupleIterator, error) {
	it, err := s.OpenFGADatastore.ReadStartingWithUser(ctx, store, filter, opts)
	if err != nil || filter.ObjectType != string(PrincipalGroup) || !opts.WithResultsSortedAscending {
		return it, err
	}
	defer it.Stop()
	var members []*openfgav1.Tuple
	for {
		member, err := it.Next(ctx)
		if errors.Is(err, storage.ErrIteratorDone) {
			return storage.NewStaticTupleIterator(members), nil
		}
		if err != nil {
			return nil, err
		}
		members = append(members, member)
	}
}
