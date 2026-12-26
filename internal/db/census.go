package db

import (
	"context"
	"time"

	"github.com/google/uuid"
)

type CensusRows struct {
	Now          time.Time
	Environments []EnvironmentRecord
	Servers      []ObservedServer
	Days         []DailyAuditEventCount
	Listeners    []TransferListener
}

// ReadCensus reads names, diagnostics, reports and activity at a single point
// in time. A nil server list includes every registration in the environment.
// Only the installation metric publisher requests all environments.
// A known nonce omits only its ciphertext, never current metadata or marks.
func (p *Pool) ReadCensus(ctx context.Context, environmentID uuid.UUID, targets EnvironmentTargets, days int, known ...[]byte) (CensusRows, error) {
	var view CensusRows
	err := p.InTransaction(ctx, func(ctx context.Context) error {
		queries := p.transaction(ctx).sql
		if p.engine == enginePostgres {
			if _, err := queries.ExecContext(ctx, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
				return queryError("start census read", err)
			}
		}
		now, err := p.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		view.Now = now
		environments := queries.NewSelect().Table("environments").Column("id", "name").Order("id")
		if environmentID != uuid.Nil {
			environments.Where("id = ?", environmentID)
		}
		if err := environments.Scan(ctx, &view.Environments); err != nil {
			return queryError("read census environments", err)
		}
		if err := p.readServerReports(ctx, environmentID, targets.ServerIDs(), &view, known); err != nil {
			return err
		}
		if environmentID != uuid.Nil && days > 0 {
			until := now.Truncate(24*time.Hour).AddDate(0, 0, 1)
			view.Days, err = p.dailyAuditEvents(ctx, environmentID, targets, until.AddDate(0, 0, -days), until)
		}
		return err
	})
	if err != nil {
		return CensusRows{}, err
	}
	return view, nil
}
