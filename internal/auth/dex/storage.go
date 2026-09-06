// Package dex contains the embedded Dex boundary. Dex-specific types and
// storage details must remain inside this package.
package dex

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	dexsql "github.com/dexidp/dex/storage/sql"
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

// Storage owns Dex's PostgreSQL-backed storage. Dex runs and owns its own
// schema migrations; Izena project migrations never reference those tables.
type Storage struct {
	config         *dexsql.Postgres
	startupTimeout time.Duration
	logger         *slog.Logger
	open           func(*dexsql.Postgres, *slog.Logger) (dexstorage.Storage, error)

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
	config, err := postgresConfig(databaseURL, startupTimeout)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Storage{config: config, startupTimeout: startupTimeout, logger: identityLogger(logger), open: (*dexsql.Postgres).Open}, nil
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

	// Dex's supported SQL implementation exposes a contextless Open method and
	// runs migrations synchronously. Do not move this call to a goroutine: a
	// canceled context must not let the caller release its outer advisory lock
	// or start a concurrent migration while this operation is still in flight.
	store, err := s.open(s.config, s.logger)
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

func postgresConfig(databaseURL string, startupTimeout time.Duration) (*dexsql.Postgres, error) {
	parsed, err := url.Parse(strings.TrimSpace(databaseURL))
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" {
		return nil, ErrInvalidDatabaseURL
	}
	database := strings.TrimPrefix(parsed.Path, "/")
	if database == "" || strings.Contains(database, "/") {
		return nil, ErrInvalidDatabaseURL
	}
	user := ""
	password := ""
	if parsed.User != nil {
		user = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	port := uint16(0)
	if parsed.Port() != "" {
		parsedPort, parseErr := strconv.ParseUint(parsed.Port(), 10, 16)
		if parseErr != nil || parsedPort == 0 {
			return nil, ErrInvalidDatabaseURL
		}
		port = uint16(parsedPort)
	}
	sslMode := parsed.Query().Get("sslmode")
	if sslMode == "" {
		sslMode = "verify-full"
	}
	connectionTimeout := int((startupTimeout + time.Second - 1) / time.Second)
	if connectionTimeout < 1 {
		connectionTimeout = 1
	}
	return &dexsql.Postgres{
		NetworkDB: dexsql.NetworkDB{
			Database:          database,
			User:              user,
			Password:          password,
			Host:              parsed.Hostname(),
			Port:              port,
			ConnectionTimeout: connectionTimeout,
		},
		SSL: dexsql.SSL{
			Mode:   sslMode,
			CAFile: parsed.Query().Get("sslrootcert"),
		},
	}, nil
}
