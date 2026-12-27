package census

import (
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/server"
)

// Server is one configured DNS connection and whether its estate was read.
type Server struct {
	ID              uuid.UUID
	EnvironmentID   uuid.UUID
	EnvironmentName string
	Name            string
	Provider        string

	DaemonType     string
	TestStatus     string
	Degraded       bool
	TestCode       string
	RecordModel    string
	ZonesRead      bool
	Incomplete     bool
	ObservedAt     time.Time
	RefreshFailed  bool
	Pending        bool
	RefreshPending bool
	storage        string
	catalogGap     bool
	expiresAt      time.Time
}

// Zone is one zone on a server.
type Zone struct {
	EnvironmentID   uuid.UUID
	EnvironmentName string
	ServerID        uuid.UUID
	ServerName      string
	ZoneID          string
	ZoneName        string
	Provider        string
	Kind            string
	DNSSEC          string
	Counts          *server.ObservedZoneCounts
	identity        server.ZoneIdentity
	serial          *int64
	withdrawn       bool
	disputed        bool
}

// Use the same signing states for inventory, summaries and metrics.
const (
	DNSSECSigned   = server.DNSSECSigned
	DNSSECUnsigned = server.DNSSECUnsigned
	DNSSECUnknown  = server.DNSSECUnknown
)
