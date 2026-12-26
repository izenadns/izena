// Package census projects shared inventory counts for authorized overviews
// and installation metrics. Record names and contents stay with the provider.
package census

import (
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

// Snapshot combines live metadata with independently observed server counts.
type Snapshot struct {
	AsOf              time.Time
	PublisherEpoch    int64
	LogicalIncomplete bool
	AuditAsOf         time.Time

	Environments []Environment
	Servers      []Server
	Zones        []Zone
	Audit        []AuditCount

	auditDays []db.DailyAuditEventCount
	listeners []db.TransferListener
	expiresAt *time.Time
}

// Environment is one administered environment.
type Environment struct {
	ID   uuid.UUID
	Name string
}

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

// AuditCount is a group of stored audit events.
type AuditCount struct {
	EnvironmentID   uuid.UUID
	EnvironmentName string
	Action          string
	ResourceType    string
	Status          string
	Count           int64
}

// Use the same signing states for inventory, summaries and metrics.
const (
	DNSSECSigned   = server.DNSSECSigned
	DNSSECUnsigned = server.DNSSECUnsigned
	DNSSECUnknown  = server.DNSSECUnknown
)

func environmentView(rows db.CensusRows) (Snapshot, map[uuid.UUID]string) {
	view := Snapshot{AsOf: rows.Now, auditDays: rows.Days}
	names := make(map[uuid.UUID]string, len(rows.Environments))
	for _, e := range rows.Environments {
		names[e.ID] = e.Name
		view.Environments = append(view.Environments, Environment{ID: e.ID, Name: e.Name})
	}
	return view, names
}
