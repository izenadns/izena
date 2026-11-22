package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/izenadns/izena/internal/db/connection"
)

var (
	ErrInvalidURL    = connection.ErrInvalidURL
	ErrInvalidConfig = errors.New("invalid database settings")
	ErrStartup       = errors.New("database startup failed")
	ErrClosed        = errors.New("database is closed")
	ErrQuery         = errors.New("database query failed")
	ErrUnique        = errors.New("unique constraint violation")
	ErrMigration     = errors.New("database migration failed")
	ErrFutureSchema  = errors.New("database schema is newer than this binary")
	ErrInvalidLock   = errors.New("invalid database lock")
)

// Error classifies a database lifecycle failure without including the DSN or
// dependency error text in its public message. Known causes such as
// cancellation and uniqueness violations remain matchable through errors.Is.
type Error struct {
	Operation string
	Kind      error
	cause     error
}

// NewError classifies a database failure while keeping its dependency cause private.
func NewError(operation string, kind, cause error) *Error {
	return &Error{Operation: operation, Kind: kind, cause: cause}
}

func (e *Error) Error() string {
	return fmt.Sprintf("database %s: %s", e.Operation, e.Kind)
}

func (e *Error) Unwrap() error {
	return errors.Join(e.Kind, safeCause(e.cause))
}

func safeCause(err error) error {
	switch {
	case errors.Is(err, ErrUnique):
		return ErrUnique
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return nil
	}
}
