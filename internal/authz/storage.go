package authz

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"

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
		openfgaserver.WithDatastore(datastore),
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
