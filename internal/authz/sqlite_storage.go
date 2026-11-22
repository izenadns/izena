package authz

import (
	"context"
	"fmt"

	"github.com/izenadns/izena/internal/db/connection"

	"github.com/openfga/openfga/assets"
	"github.com/openfga/openfga/pkg/storage/sqlcommon"
	fgasqlite "github.com/openfga/openfga/pkg/storage/sqlite"
	"github.com/pressly/goose/v3"
)

func openSQLiteStorage(ctx, runtimeContext context.Context, directory string) (*Storage, error) {
	database, err := connection.Open(ctx, directory, connection.OpenFGAFile)
	if err != nil {
		return nil, fmt.Errorf("%w: open SQLite datastore", ErrUnavailable)
	}
	if err := applyMigrations(ctx, database, goose.DialectSQLite3, assets.SqliteMigrationDir); err != nil {
		_ = database.Close()
		return nil, ErrMigration
	}
	// OpenFGA can traverse relationships concurrently while an iterator is
	// still holding its connection. WAL permits concurrent readers.
	database.SetMaxOpenConns(10)
	datastore, err := fgasqlite.NewWithDB(database, sqlcommon.NewConfig(
		sqlcommon.WithMaxTuplesPerWrite(maxAtomicRelationshipWrites),
	))
	if err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("%w: initialize datastore", ErrUnavailable)
	}
	result, err := newStorage(datastore, runtimeContext)
	if err != nil {
		datastore.Close()
		return nil, err
	}
	return result, nil
}
