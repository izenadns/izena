// Package census projects environment activity for authorized overviews and installation metrics.
package census

import (
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

// Snapshot combines live environment metadata and activity.
type Snapshot struct {
	AsOf           time.Time
	PublisherEpoch int64
	AuditAsOf      time.Time

	Environments []Environment
	Inventory
	Audit []AuditCount

	auditDays []db.DailyAuditEventCount
}

// Environment is one administered environment.
type Environment struct {
	ID   uuid.UUID
	Name string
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

func environmentView(rows db.CensusRows) (Snapshot, map[uuid.UUID]string) {
	view := Snapshot{AsOf: rows.Now, auditDays: rows.Days}
	names := make(map[uuid.UUID]string, len(rows.Environments))
	for _, e := range rows.Environments {
		names[e.ID] = e.Name
		view.Environments = append(view.Environments, Environment{ID: e.ID, Name: e.Name})
	}
	return view, names
}
