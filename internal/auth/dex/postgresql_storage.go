package dex

import (
	"context"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	dexsql "github.com/dexidp/dex/storage/sql"
)

func postgresOpener(databaseURL string, timeout time.Duration, logger *slog.Logger) (func(context.Context) (dexstorage.Storage, error), error) {
	config, err := postgresConfig(databaseURL, timeout)
	if err != nil {
		return nil, err
	}
	// Dex's PostgreSQL opener runs its migrations synchronously. Keep
	// the startup lock until Open returns even if the caller cancels.
	return func(context.Context) (dexstorage.Storage, error) { return config.Open(logger) }, nil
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
