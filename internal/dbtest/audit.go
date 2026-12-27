package dbtest

import (
	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

// FinalizeAuditEvent applies a completion to a pending event in a test store.
func FinalizeAuditEvent(events []db.AuditEventRecord, id uuid.UUID, finalization db.AuditEventFinalization) (db.AuditEventRecord, error) {
	for i := range events {
		event := &events[i]
		if event.ID == id && event.Status == "started" {
			err := event.ApplyFinalization(finalization)
			return *event, err
		}
	}
	return db.AuditEventRecord{}, db.ErrAuditEventNotFound
}
