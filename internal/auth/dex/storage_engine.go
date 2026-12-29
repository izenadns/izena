package dex

import (
	"context"
	"log/slog"
	"time"

	dexstorage "github.com/dexidp/dex/storage"

	"github.com/izenadns/izena/internal/db/connection"
)

func storageEngine(location connection.Location, startupTimeout time.Duration, logger *slog.Logger) (storageOpener, bool, error) {
	if location.Engine == connection.SQLite {
		return func(ctx context.Context) (dexstorage.Storage, error) { return openSQLite(ctx, location.Directory) }, true, nil
	}
	open, err := postgresOpener(location.PostgresURL, startupTimeout, logger)
	return open, false, err
}
