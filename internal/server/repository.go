package server

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

var ErrInvalidServer = errors.New("invalid DNS connection")

// Store is the persistence boundary for server lifecycle operations. It
// exposes encrypted credential columns only to the server service.
type Store interface {
	DNSWriteCapacity() int
	LockDNS(context.Context, uuid.UUID, string, func(context.Context) error) error
	FindZoneRead(context.Context, uuid.UUID, string, string) (db.ZoneRead, error)
	ClaimZoneRead(context.Context, db.ZoneRead) (db.ZoneRead, error)
	PublishZoneRead(context.Context, db.ZoneRead, uuid.UUID, uint64) error
	InvalidateZoneReads(context.Context, uuid.UUID, string) error
	TransferListeners(context.Context, uuid.UUID, []uuid.UUID) ([]db.TransferListener, error)
	ReplaceTransferListeners(context.Context, uuid.UUID, uuid.UUID, []string) error
	RenameMember(context.Context, db.ServerRecord) error
	SaveMembers(context.Context, db.ServerRecord) error
	CheckZoneRead(context.Context, db.ZoneRead) error
	ReleaseZoneRead(context.Context, uuid.UUID) (bool, error)
	ZoneState(context.Context, uuid.UUID, string) (string, bool, error)
	PendingZoneDeletions(context.Context, []uuid.UUID) ([]db.PendingZone, error)
	InventoryRevisions(context.Context, []uuid.UUID) (map[uuid.UUID]db.InventoryRevision, error)
	LoadStates(context.Context, ...string) (map[string][]byte, error)
	SaveState(context.Context, string, []byte) error
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	CreateServer(context.Context, db.ServerRecord) (db.ServerRecord, error)
	ServerByID(context.Context, uuid.UUID) (db.ServerRecord, error)
	ServerRegistrationsByTarget(context.Context, string, string) ([]db.ServerRegistration, error)
	ListServersByEnvironment(context.Context, uuid.UUID, []uuid.UUID, int, int) ([]db.ServerRecord, int64, error)
	DeleteServer(context.Context, uuid.UUID, uuid.UUID) error
	UpdateServer(context.Context, db.ServerRecord, time.Time, time.Time, bool) (db.ServerRecord, error)
	UpdateServerName(context.Context, db.ServerRecord) (db.ServerRecord, error)
	UpdateServerDiagnostics(context.Context, db.ServerRecord, db.ServerDiagnosticsRevision) (db.ServerRecord, error)
}
