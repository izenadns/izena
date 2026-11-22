package dex

import (
	"context"
	"crypto/sha256"

	"github.com/izenadns/izena/internal/db/connection"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	dexstorage "github.com/dexidp/dex/storage"
	dexclient "github.com/dexidp/dex/storage/ent/client"
	dexdb "github.com/dexidp/dex/storage/ent/db"
)

// Build Dex's storage client with its own schema and hashing configuration,
// supplying the SQLite driver through Ent's public database/sql adapter.
func openSQLite(ctx context.Context, directory string) (dexstorage.Storage, error) {
	pool, err := connection.Open(ctx, directory, connection.DexFile)
	if err != nil {
		return nil, err
	}
	driver := entsql.OpenDB(dialect.SQLite, pool)
	store := dexclient.NewDatabase(
		dexclient.WithClient(dexdb.NewClient(dexdb.Driver(driver))),
		dexclient.WithHasher(sha256.New),
	)
	if err := store.Schema().Create(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}
