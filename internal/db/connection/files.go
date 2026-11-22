// Package connection parses storage locations and opens the SQLite files shared by the application and embedded services.
package connection

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/gofrs/flock"
)

const (
	ApplicationFile = "izena.db"
	DexFile         = "dex.db"
	OpenFGAFile     = "openfga.db"
)

// The lock guards the lifetime of one Izena process, including startup
// across the three independent stores. The lock file must stay in place.
var ErrDirectoryInUse = errors.New("SQLite directory is already in use")

func LockDirectory(directory string) (func(), error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	lock := flock.New(filepath.Join(directory, ".izena.lock"), flock.SetPermissions(0o600))
	acquired, err := lock.TryLock()
	if err != nil || !acquired {
		_ = lock.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrDirectoryInUse
	}
	return func() { _ = lock.Close() }, nil
}

func Open(ctx context.Context, directory, filename string) (*sql.DB, error) {
	if err := registerFunctions(); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, filename)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the operator configures the directory and the application owns the filenames
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}

	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	if !strings.HasPrefix(dsn.Path, "/") {
		dsn.Path = "/" + dsn.Path
	}
	options := dsn.Query()
	options.Set("_foreign_keys", "1")
	options.Set("_busy_timeout", "5000")
	options.Set("_txlock", "immediate")
	if filename == ApplicationFile {
		// An integer UTC instant preserves ordering, equality, and microsecond
		// precision for deadlines, optimistic revisions, and audit cursors.
		options.Set("_time_integer_format", "unix_micro")
		options.Set("_inttotime", "1")
	}
	dsn.RawQuery = options.Encode()

	pool, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	pool.SetMaxOpenConns(1)
	var journalMode string
	if err := pool.QueryRowContext(ctx, "pragma journal_mode = WAL").Scan(&journalMode); err != nil {
		_ = pool.Close()
		return nil, err
	}
	if journalMode != "wal" {
		_ = pool.Close()
		return nil, errors.New("SQLite WAL mode is unavailable")
	}
	return pool, nil
}
