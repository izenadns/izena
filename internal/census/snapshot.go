// Package census keeps the current platform snapshot. Metrics export and the
// environment overview both read this value. The snapshot stores zone identity
// and record totals. Record names and contents stay with their provider.
package census

import (
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/server"
)

// Snapshot is one completed pass over the platform.
type Snapshot struct {
	CollectedAt  time.Time
	Duration     time.Duration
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
	DaemonType      string
	TestStatus      string
	TestCode        string
	RecordModel     string
	ZonesRead       bool
	Incomplete      bool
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

// ForEnvironment returns the part of the census the homepage of one
// environment can show. Authorization stays with the caller.
func (s Snapshot) ForEnvironment(id uuid.UUID) Snapshot {
	out := Snapshot{CollectedAt: s.CollectedAt, Duration: s.Duration}
	if id == uuid.Nil {
		return out
	}
	for _, environment := range s.Environments {
		if environment.ID == id {
			out.Environments = append(out.Environments, environment)
		}
	}
	for _, item := range s.Servers {
		if item.EnvironmentID == id {
			out.Servers = append(out.Servers, item)
		}
	}
	for _, item := range s.Zones {
		if item.EnvironmentID == id {
			out.Zones = append(out.Zones, item)
		}
	}
	for _, item := range s.Records {
		if item.EnvironmentID == id {
			out.Records = append(out.Records, item)
		}
	}
	for _, item := range s.Audit {
		if item.EnvironmentID == id {
			out.Audit = append(out.Audit, item)
		}
	}
	for _, item := range s.AuditDays {
		if item.EnvironmentID == id {
			out.AuditDays = append(out.AuditDays, item)
		}
	}
	return out
}

// Zone groups use the server package vocabulary.
const (
	DNSSECSigned   = server.DNSSECSigned
	DNSSECUnsigned = server.DNSSECUnsigned
	DNSSECUnknown  = server.DNSSECUnknown
)
