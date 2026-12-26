package census

import (
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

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
