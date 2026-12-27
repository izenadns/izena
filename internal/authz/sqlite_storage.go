package authz

import (
	"context"

	"github.com/izenadns/izena/internal/db/connection"

	"github.com/openfga/openfga/assets"
	"github.com/openfga/openfga/pkg/storage/sqlcommon"
	fgasqlite "github.com/openfga/openfga/pkg/storage/sqlite"
	"github.com/pressly/goose/v3"
)

func (r *Runtime) openSQLiteStorage(ctx context.Context) (*RelationshipAdapter, error) {
	database, err := connection.Open(ctx, r.location.Directory, connection.OpenFGAFile)
	if err != nil {
		return nil, ErrUnavailable
	}
	if err := applyMigrations(ctx, database, goose.DialectSQLite3, assets.SqliteMigrationDir); err != nil {
		_ = database.Close()
		return nil, ErrMigration
	}
	// OpenFGA can traverse relationships concurrently while an iterator is
	// still holding its connection. WAL permits concurrent readers.
	database.SetMaxOpenConns(10)
	config := sqlcommon.NewConfig(sqlcommon.WithMaxTuplesPerWrite(maxEmbeddedRequestItems))
	datastore, err := fgasqlite.NewWithDB(database, config)
	if err != nil {
		_ = database.Close()
		return nil, ErrUnavailable
	}
	return newStorage(datastore)
}
