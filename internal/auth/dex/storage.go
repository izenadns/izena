// Package dex contains the embedded Dex boundary. Dex-specific types and
// storage details must remain inside this package.
package dex

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/db/connection"

	dexstorage "github.com/dexidp/dex/storage"
)

var (
	ErrInvalidDatabaseURL = errors.New("invalid dex database URL")
	ErrStorageUnavailable = errors.New("dex storage is unavailable")
	ErrStorageStartup     = errors.New("dex storage startup failed")
	ErrStorageClosed      = errors.New("dex storage is closed")
)

// Error is the stable error boundary exposed by the embedded Dex component.
// Dependency error text is intentionally private so DSNs and SQL details do
// not escape through logs or HTTP diagnostics.
type Error struct {
	Operation string
	Kind      error
	cause     error
}

func (e *Error) Error() string {
	return fmt.Sprintf("dex %s: %s", e.Operation, e.Kind)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	if errors.Is(e.cause, context.Canceled) {
		return errors.Join(e.Kind, context.Canceled)
	}
	if errors.Is(e.cause, context.DeadlineExceeded) {
		return errors.Join(e.Kind, context.DeadlineExceeded)
	}
	return e.Kind
}

// Storage owns the embedded Dex storage. Dex runs and owns its own
// schema migrations; Izena project migrations never reference those tables.
type Storage struct {
	startupTimeout time.Duration
	open           func(context.Context) (dexstorage.Storage, error)

	mu    sync.RWMutex
	store dexstorage.Storage
}

// String intentionally omits the configured DSN and all upstream connection
// details. Storage values may appear in startup diagnostics or test failures;
// formatting them must never disclose database credentials.
func (s *Storage) String() string {
	return "dex storage"
}

func (s *Storage) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "dex storage")
}

// NewStorage validates the connection settings without opening a database.
// Opening is deferred to Start so a caller can compose all startup
// dependencies before the process is marked ready.
func NewStorage(databaseURL string, startupTimeout time.Duration, logger *slog.Logger) (*Storage, error) {
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, ErrInvalidDatabaseURL
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger = identityLogger(logger)
	var open func(context.Context) (dexstorage.Storage, error)
	switch location.Engine {
	case connection.PostgreSQL:
		open, err = postgresOpener(databaseURL, startupTimeout, logger)
		if err != nil {
			return nil, err
		}
	case connection.SQLite:
		open = func(ctx context.Context) (dexstorage.Storage, error) { return openSQLite(ctx, location.Directory) }
	}
	return &Storage{startupTimeout: startupTimeout, open: open}, nil
}

// start opens Dex storage and lets the supported Dex SQL implementation run
// its migrations. Runtime serializes storage startup and shutdown.
func (s *Storage) start(ctx context.Context) error {
	if s == nil {
		return &Error{Operation: "start", Kind: ErrStorageUnavailable}
	}
	if err := ctx.Err(); err != nil {
		return &Error{Operation: "start", Kind: ErrStorageStartup, cause: err}
	}

	s.mu.RLock()
	started := s.store != nil
	s.mu.RUnlock()
	if started {
		return nil
	}

	startupContext, cancel := context.WithTimeout(ctx, s.startupTimeout)
	defer cancel()
	store, err := s.open(startupContext)
	if err != nil {
		return &Error{Operation: "start", Kind: ErrStorageStartup, cause: err}
	}
	if err := ctx.Err(); err != nil {
		_ = store.Close()
		return &Error{Operation: "start", Kind: ErrStorageStartup, cause: err}
	}
	s.mu.Lock()
	s.store = store
	s.mu.Unlock()
	return nil
}

func (s *Storage) close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	store := s.store
	s.store = nil
	s.mu.Unlock()
	if store == nil {
		return nil
	}
	if err := store.Close(); err != nil {
		return &Error{Operation: "close", Kind: ErrStorageClosed, cause: err}
	}
	return nil
}

// Store returns the upstream storage only to code in this package. Keeping
// this method unexported prevents application packages from coupling to Dex.
func (s *Storage) storeBackend() (dexstorage.Storage, error) {
	if s == nil {
		return nil, ErrStorageUnavailable
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.store == nil {
		return nil, ErrStorageUnavailable
	}
	return s.store, nil
}
