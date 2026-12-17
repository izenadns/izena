package census

import (
	"cmp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

const (
	DefaultInterval = 5 * time.Minute
	AuditWindowDays = 20
)

type auditCountKey struct {
	environmentID   uuid.UUID
	environmentName string
	action          string
	resourceType    string
	status          string
}

func compactAuditCounts(audits []db.AuditEventCount, names map[uuid.UUID]string) []AuditCount {
	if len(audits) == 0 {
		return nil
	}
	merged := make(map[auditCountKey]int64, len(audits))
	for _, count := range audits {
		if count.Count <= 0 {
			continue
		}
		var envID uuid.UUID
		envName := "none"
		if count.EnvironmentID != nil && *count.EnvironmentID != uuid.Nil {
			if _, live := names[*count.EnvironmentID]; live {
				envID = *count.EnvironmentID
				envName = resourceName(names, envID)
			} else {
				// Collapse deleted or unverified path UUIDs into one bounded bucket.
				envID = uuid.Nil
				envName = "unknown"
			}
		}
		key := auditCountKey{
			environmentID:   envID,
			environmentName: envName,
			action:          count.Action,
			resourceType:    count.ResourceType,
			status:          count.Status,
		}
		merged[key] += count.Count
	}
	out := make([]AuditCount, 0, len(merged))
	for key, total := range merged {
		out = append(out, AuditCount{
			EnvironmentID:   key.environmentID,
			EnvironmentName: key.environmentName,
			Action:          key.action,
			ResourceType:    key.resourceType,
			Status:          key.status,
			Count:           total,
		})
	}
	slices.SortFunc(out, func(a, b AuditCount) int {
		return cmp.Or(
			cmp.Compare(a.EnvironmentID.String(), b.EnvironmentID.String()),
			cmp.Compare(a.EnvironmentName, b.EnvironmentName),
			cmp.Compare(a.Action, b.Action),
			cmp.Compare(a.ResourceType, b.ResourceType),
			cmp.Compare(a.Status, b.Status),
		)
	})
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

func serverView(record db.ServerRecord, names map[uuid.UUID]string) Server {
	status := "untested"
	if record.LastTestStatus != nil {
		switch *record.LastTestStatus {
		case "passed", "failed":
			status = *record.LastTestStatus
		default:
			status = "unknown"
		}
	}
	daemon := "unknown"
	if record.DiscoveredDaemonType != nil && *record.DiscoveredDaemonType != "" {
		daemon = *record.DiscoveredDaemonType
	}
	var code string
	if record.LastTestCode != nil {
		code = sanitizeTestCode(*record.LastTestCode)
	}
	return Server{
		ID: record.ID, EnvironmentID: record.EnvironmentID, EnvironmentName: resourceName(names, record.EnvironmentID),
		Name: record.Name, Provider: record.ProviderID, DaemonType: daemon, TestStatus: status,
		TestCode: code,
	}
}

func sanitizeTestCode(raw string) string {
	trimmed := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if utf8.RuneCountInString(trimmed) <= 100 {
		return trimmed
	}
	runes := []rune(trimmed)
	return string(runes[:100])
}

type auditDayKey struct {
	environmentID uuid.UUID
	serverID      uuid.UUID
	zoneID        string
	resourceType  string
	day           string
	status        string
}

type serverZonePair struct {
	serverID uuid.UUID
	zoneID   string
}

func compactAuditDays(counts []db.DailyAuditEventCount, names map[uuid.UUID]string, servers []Server, zones []Zone) []AuditDayCount {
	if len(counts) == 0 {
		return []AuditDayCount{}
	}
	liveServerEnv := make(map[uuid.UUID]uuid.UUID, len(servers))
	zonesReadServers := make(map[uuid.UUID]bool, len(servers))
	for _, srv := range servers {
		liveServerEnv[srv.ID] = srv.EnvironmentID
		zonesReadServers[srv.ID] = srv.ZonesRead
	}
	liveZones := make(map[serverZonePair]struct{}, len(zones))
	for _, z := range zones {
		liveZones[serverZonePair{serverID: z.ServerID, zoneID: z.ZoneID}] = struct{}{}
	}

	merged := make(map[auditDayKey]int64, len(counts))
	for _, count := range counts {
		if count.EnvironmentID == nil || *count.EnvironmentID == uuid.Nil || count.Count <= 0 {
			continue
		}
		envID := *count.EnvironmentID
		if _, live := names[envID]; !live {
			continue
		}
		var serverID uuid.UUID
		if count.ServerID != nil {
			serverID = *count.ServerID
		}
		var zoneID string
		if count.ZoneID != nil {
			zoneID = *count.ZoneID
		}
		switch {
		case serverID == uuid.Nil:
			zoneID = ""
		case liveServerEnv[serverID] != envID:
			serverID = uuid.Nil
			zoneID = ""
		case zoneID != "" && zonesReadServers[serverID]:
			if _, ok := liveZones[serverZonePair{serverID: serverID, zoneID: zoneID}]; !ok {
				zoneID = ""
			}
		}
		key := auditDayKey{
			environmentID: envID,
			serverID:      serverID,
			zoneID:        zoneID,
			resourceType:  count.ResourceType,
			day:           count.Day,
			status:        count.Status,
		}
		merged[key] += count.Count
	}

	out := make([]AuditDayCount, 0, len(merged))
	for key, total := range merged {
		out = append(out, AuditDayCount{
			EnvironmentID:   key.environmentID,
			EnvironmentName: resourceName(names, key.environmentID),
			ServerID:        key.serverID,
			ZoneID:          key.zoneID,
			ResourceType:    key.resourceType,
			Day:             key.day,
			Status:          key.status,
			Count:           total,
		})
	}
	slices.SortFunc(out, func(a, b AuditDayCount) int {
		return cmp.Or(
			cmp.Compare(a.EnvironmentID.String(), b.EnvironmentID.String()),
			cmp.Compare(a.ServerID.String(), b.ServerID.String()),
			cmp.Compare(a.ZoneID, b.ZoneID),
			cmp.Compare(a.ResourceType, b.ResourceType),
			cmp.Compare(a.Day, b.Day),
			cmp.Compare(a.Status, b.Status),
		)
	})
	return out
}
