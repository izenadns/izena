// Package census projects shared inventory counts for authorized overviews
// and installation metrics. Record names and contents stay with the provider.
package census

import (
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/server"
)

// Snapshot combines live metadata with independently observed server counts.
type Snapshot struct {
	AsOf           time.Time
	PublisherEpoch int64
	AuditAsOf      time.Time

	Environments []Environment
	Servers      []Server
	Zones        []Zone
	Records      []RecordCount
	Audit        []AuditCount
	AuditDays    []AuditDayCount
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

	DaemonType    string
	TestStatus    string
	TestCode      string
	RecordModel   string
	ZonesRead     bool
	Incomplete    bool
	ObservedAt    time.Time
	RefreshFailed bool
	Pending       bool
}

// Zone is one zone on a server.
type Zone struct {
	EnvironmentID     uuid.UUID
	EnvironmentName   string
	ServerID          uuid.UUID
	ServerName        string
	ZoneID            string
	ZoneName          string
	Provider          string
	Kind              string
	DNSSEC            string
	RecordsIncomplete bool
}

// RecordCount is how many stored records or RRsets of one type a zone has.
type RecordCount struct {
	EnvironmentID   uuid.UUID
	EnvironmentName string
	ServerID        uuid.UUID
	ServerName      string
	ZoneID          string
	ZoneName        string
	Provider        string
	Model           string
	Type            string
	Count           int64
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

// AuditDayCount is one UTC calendar day's stored audit events grouped by scope, resource type, and status.
type AuditDayCount struct {
	EnvironmentID   uuid.UUID
	EnvironmentName string
	ServerID        uuid.UUID
	ZoneID          string
	ResourceType    string
	Day             string
	Status          string
	Count           int64
}

// Zone groups use the server package vocabulary.
const (
	DNSSECSigned   = server.DNSSECSigned
	DNSSECUnsigned = server.DNSSECUnsigned
	DNSSECUnknown  = server.DNSSECUnknown
)
