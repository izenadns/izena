package db

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const ReportLifetime = 30 * time.Minute

type ServerReport struct {
	bun.BaseModel `bun:"table:server_reports"`
	ServerID      uuid.UUID `bun:",pk"`
	JobID         int64
	Revision      int64
	ObservedAt    int64
	CompletedAt   int64
	Version       uint8
	Nonce         []byte
	Ciphertext    []byte
}

type ObservedServer struct {
	ServerRecord
	ServerReport
	Failures       int
	ListingJob     int64
	Counting       bool
	Degraded       bool
	MarkRevision   int64
	RefreshPending bool
	Marks          map[string]InventoryMark `bun:"-"`
}

func saveServerReport(ctx context.Context, tx bun.Tx, report ServerReport) error {
	_, err := tx.NewInsert().Model(&report).
		On("CONFLICT (server_id) DO UPDATE").
		Set("job_id = excluded.job_id, revision = excluded.revision").
		Set("observed_at = excluded.observed_at, completed_at = excluded.completed_at").
		Set("version = excluded.version, nonce = excluded.nonce, ciphertext = excluded.ciphertext").
		Exec(ctx)
	return queryError("publish DNS report", err)
}

// An edit may invalidate counts without requesting another listing.
func (s ObservedServer) CountsPending() bool {
	return s.JobID > 0 && s.MarkRevision != s.Revision
}

func (p *Pool) reportRows(q bun.IDB) *bun.SelectQuery {
	return q.NewSelect().TableExpr("servers AS s").
		Join("JOIN server_work w ON w.server_id = s.id AND w.kind = ?", InventoryWork).
		Join("LEFT JOIN server_reports r").
		JoinOn("r.server_id = s.id").
		JoinOn("s.last_test_status IS DISTINCT FROM 'failed' AND s.target_key <> ''").
		JoinOn("r.completed_at > ? - ? AND r.completed_at <= ?", p.clockMicros(), ReportLifetime.Microseconds(), p.clockMicros())
}

// ReadPublications fetches only the eligible encrypted payloads. Scope,
// current marks and expiry are checked again after decoding.
func (p *Pool) ReadPublications(ctx context.Context, env uuid.UUID, ids []uuid.UUID) ([]ObservedServer, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []ObservedServer
	sel := p.reportRows(q).Column("s.id", "s.configuration_updated_at", "r.*").
		ColumnExpr("w.revision AS mark_revision").Where("r.server_id IS NOT NULL")
	if env != uuid.Nil {
		sel.Where("s.environment_id = ?", env)
	}
	if ids != nil {
		sel.Where("s.id IN (?)", bun.List(ids))
	}
	err = sel.Scan(ctx, &rows)
	return rows, queryError("read zone observations", err)
}

func (p *Pool) ReadServerReports(ctx context.Context, env uuid.UUID, ids []uuid.UUID) ([]ObservedServer, error) {
	rows, err := p.ReadPublications(ctx, env, ids)
	if err != nil {
		return nil, err
	}
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	return rows, loadMarks(ctx, q, rows)
}

// CurrentSamples checks the publication and the keys invalidated since
// collection in one statement. A concurrent edit can hide one count without
// removing all the other counts from the live page.
func (p *Pool) CurrentSamples(ctx context.Context, prior ObservedServer) (time.Time, map[string]bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return time.Time{}, nil, err
	}
	var rows []struct {
		Now     int64
		ZoneKey string
	}
	err = p.reportRows(q).Join("LEFT JOIN inventory_marks m ON m.server_id = s.id").
		ColumnExpr("? AS now, COALESCE(m.zone_key, '') AS zone_key", p.clockMicros()).
		Where("s.id = ? AND s.configuration_updated_at = ? AND r.job_id = ? AND r.nonce = ?", prior.ID, p.dbTime(prior.ConfigurationUpdatedAt), prior.JobID, prior.Nonce).Scan(ctx, &rows)
	if err != nil || len(rows) == 0 {
		return time.Time{}, nil, queryError("check inventory publication", err)
	}
	stale := make(map[string]bool, len(rows))
	for _, row := range rows {
		if row.ZoneKey != "" {
			stale[row.ZoneKey] = true
		}
	}
	return time.UnixMicro(rows[0].Now), stale, nil
}

type InventoryRows struct {
	CensusRows
	Servers   []ObservedServer
	Listeners []TransferListener
}

// ReadInventory reads live registrations, diagnostic state, reports and activity
// in the same snapshot. A known nonce omits only a report's ciphertext.
func (p *Pool) ReadInventory(ctx context.Context, environmentID uuid.UUID, targets EnvironmentTargets, days int, known ...[]byte) (InventoryRows, error) {
	var view InventoryRows
	rows, err := p.readCensus(ctx, environmentID, targets, days, func(ctx context.Context) error {
		return p.readServerReports(ctx, environmentID, targets.ServerIDs(), &view, known)
	})
	if err != nil {
		return InventoryRows{}, err
	}
	view.CensusRows = rows
	return view, nil
}

func (p *Pool) readServerReports(ctx context.Context, environmentID uuid.UUID, serverIDs []uuid.UUID, view *InventoryRows, known [][]byte) error {
	queries := p.transaction(ctx).sql
	var err error
	view.Listeners, err = p.TransferListeners(ctx, environmentID, serverIDs)
	if err != nil {
		return err
	}
	servers := p.reportRows(queries).
		ColumnExpr("w.revision AS mark_revision").
		ColumnExpr("r.job_id IS NOT NULL AND w.running AND w.job_id = r.job_id AS counting").
		ColumnExpr("(w.requested > 0 OR "+listingInFlight+") AS refresh_pending").
		Column("s.id", "s.environment_id", "s.name", "s.provider_id", "s.target_key", "s.discovered_daemon_type",
			"s.last_test_status", "s.last_test_code", "s.configuration_updated_at", "w.failures",
			"r.server_id", "r.job_id", "r.revision", "r.observed_at", "r.completed_at", "r.version", "r.nonce").
		Order("s.id")
	// Project only the endpoint health flag. A census never needs to
	// load endpoint settings or credential envelopes.
	if p.engine == enginePostgres {
		servers.ColumnExpr(`COALESCE(s.last_test_status = 'passed' AND s.members @> '[{"LastTestStatus":"failed"}]'::jsonb,FALSE) AS degraded`)
	} else {
		servers.ColumnExpr(`COALESCE(s.last_test_status = 'passed' AND EXISTS (
				SELECT 1 FROM json_each(s.members) WHERE json_extract(value,'$.LastTestStatus')='failed'),FALSE) AS degraded`)
	}
	if len(known) == 0 {
		servers.Column("r.ciphertext")
	} else {
		servers.ColumnExpr("CASE WHEN r.nonce NOT IN (?) THEN r.ciphertext END AS ciphertext", bun.List(known))
	}
	if environmentID != uuid.Nil {
		servers.Where("s.environment_id = ?", environmentID)
	}
	if serverIDs != nil {
		servers.Where("s.id IN (?)", bun.List(serverIDs))
	}
	if err := servers.Scan(ctx, &view.Servers); err != nil {
		return queryError("read server reports", err)
	}
	return loadMarks(ctx, queries, view.Servers)
}

// DiscardReport cannot remove a newer publication, even in the same revision.
func (p *Pool) DiscardReport(ctx context.Context, report ServerReport) error {
	return p.withInventoryLock(ctx, report.ServerID, func(ctx context.Context, q bun.Tx) error {
		_, err := q.NewDelete().Model((*ServerReport)(nil)).Where("server_id = ? AND job_id = ? AND version = ? AND nonce = ?", report.ServerID, report.JobID, report.Version, report.Nonce).Exec(ctx)
		return queryError("discard DNS report", err)
	})
}

// ExpireReports is bounded so that cleanup cannot monopolize the control queue.
func (p *Pool) ExpireReports(ctx context.Context) error {
	queries, err := p.queries(ctx)
	if err != nil {
		return err
	}
	cutoff := bun.SafeQuery("? - ?", p.clockMicros(), ReportLifetime.Microseconds())
	expired := queries.NewSelect().Table("server_reports").Column("server_id").Where("completed_at <= ?", cutoff).Order("completed_at").Limit(128)
	_, err = queries.NewDelete().Model((*ServerReport)(nil)).Where("completed_at <= ? AND server_id IN (?)", cutoff, expired).Exec(ctx)
	if err != nil {
		return queryError("expire DNS reports", err)
	}
	// Failed or abandoned jobs may never reach SaveListing. Reclaim their
	// comparisons, and marks once no publication or attempt can use them.
	for _, table := range []string{"inventory_checks", "inventory_marks"} {
		inactive := queries.NewSelect().TableExpr("server_work w").Column("w.server_id").
			Where("w.kind = ? AND (NOT w.running OR w.lease_until <= ?)", InventoryWork, p.clockMicros()).
			Where("EXISTS (SELECT 1 FROM ? m WHERE m.server_id = w.server_id)", bun.Ident(table)).
			Order("w.server_id").Limit(128)
		if table == "inventory_marks" {
			inactive.Where("NOT EXISTS (SELECT 1 FROM server_reports r WHERE r.server_id = w.server_id)")
		}
		if p.engine == enginePostgres {
			inactive.For("UPDATE SKIP LOCKED")
		}
		if _, err := queries.NewDelete().Table(table).Where("server_id IN (?)", inactive).Exec(ctx); err != nil {
			return queryError("expire abandoned inventory evidence", err)
		}
	}
	return nil
}
