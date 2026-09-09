package server

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

var ErrInvalidServer = errors.New("invalid PowerDNS server")

// Store is the persistence boundary for server lifecycle operations. It
// exposes encrypted credential columns only to the server service.
type Store interface {
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	CreatePDNSServer(context.Context, db.PDNSServerRecord) (db.PDNSServerRecord, error)
	PDNSServerByID(context.Context, uuid.UUID) (db.PDNSServerRecord, error)
	PDNSServerRegistrations(context.Context, uuid.UUID, uuid.UUID) ([]db.PDNSServerRegistration, error)
	ListPDNSServersByEnvironment(context.Context, uuid.UUID, []uuid.UUID, int, int) ([]db.PDNSServerRecord, int64, error)
	DeletePDNSServer(context.Context, uuid.UUID, uuid.UUID) error
	UpdatePDNSServer(context.Context, db.PDNSServerRecord, time.Time, time.Time) (db.PDNSServerRecord, error)
	UpdatePDNSServerMetadata(context.Context, db.PDNSServerRecord, db.PDNSServerMetadataChanges) (db.PDNSServerRecord, error)
	UpdatePDNSServerDiagnostics(context.Context, db.PDNSServerRecord, db.PDNSServerDiagnosticsRevision) (db.PDNSServerRecord, error)
}
