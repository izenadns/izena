package census

import (
	"time"

	"github.com/izenadns/izena/internal/db"
)

type Inventory struct {
	LogicalIncomplete bool
	Servers           []Server
	Zones             []Zone
	listeners         []db.TransferListener
	expiresAt         *time.Time
}

type InventorySummary struct {
	ExpiresAt      *time.Time
	CollectedAt    *time.Time
	RefreshPending bool
	Servers        []ServerSummary
	Zones          ZoneSummary
	Records        RecordSummary
}
