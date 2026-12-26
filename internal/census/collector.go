package census

import (
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

const (
	DefaultInterval = 5 * time.Minute
	AuditWindowDays = 20
)

func compactAuditCounts(audits []db.AuditEventCount, names map[uuid.UUID]string) []AuditCount {
	if len(audits) == 0 {
		return nil
	}
	merged := make(map[AuditCount]int64, len(audits))
	for _, count := range audits {
		if count.Count <= 0 {
			continue
		}
		key := AuditCount{
			EnvironmentName: "none", Action: count.Action, ResourceType: count.ResourceType, Status: count.Status,
		}
		if id := count.EnvironmentID; id != nil && *id != uuid.Nil {
			key.EnvironmentName = resourceName(names, *id)
			// Collapse deleted or unverified path UUIDs into one bounded bucket.
			if _, live := names[*id]; live {
				key.EnvironmentID = *id
			}
		}
		merged[key] += count.Count
	}
	out := make([]AuditCount, 0, len(merged))
	for key, total := range merged {
		key.Count = total
		out = append(out, key)
	}
	return out
}

func resourceName(names map[uuid.UUID]string, id uuid.UUID) string {
	if id == uuid.Nil {
		return "none"
	}
	if name := strings.TrimSpace(names[id]); name != "" {
		return name
	}
	return "unknown"
}
