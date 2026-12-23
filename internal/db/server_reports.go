package db

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const ReportLifetime = 30 * time.Minute

type ServerReport struct {
	bun.BaseModel `bun:"table:server_reports"`
	ServerID      uuid.UUID `bun:",pk"`
	JobID         int64
	Generation    int64
	ObservedAt    int64
	CompletedAt   int64
	Version       uint8
	Nonce         []byte
	Ciphertext    []byte
}

type ObservedServer struct {
	ServerRecord
	ServerReport
	Failures int
	Pending  bool
}

type CensusRows struct {
	Now          time.Time
	Environments []EnvironmentRecord
	Servers      []ObservedServer
	Days         []DailyAuditEventCount
}

func (p *Pool) DatabaseTime(ctx context.Context) (time.Time, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return time.Time{}, err
	}
	var now int64
	if err := queries.NewSelect().ColumnExpr("?", p.clockMicros()).Scan(ctx, &now); err != nil {
		return time.Time{}, queryError("read database clock", err)
	}
	return time.UnixMicro(now).UTC(), nil
}

// SaveServerReport runs inside the guarded completion transaction.
func (p *Pool) SaveServerReport(ctx context.Context, report ServerReport) error {
	tx := p.transaction(ctx)
	if tx == nil {
		return ErrInvalidLock
	}
	_, err := tx.sql.NewInsert().Model(&report).
		On("CONFLICT (server_id) DO UPDATE").
		Set("job_id = excluded.job_id, generation = excluded.generation").
		Set("observed_at = excluded.observed_at, completed_at = excluded.completed_at").
		Set("version = excluded.version, nonce = excluded.nonce, ciphertext = excluded.ciphertext").
		Exec(ctx)
	return queryError("publish DNS report", err)
}

// Overview and metrics can show the last observation during a DNS write
// or its follow-up census. Live zone lookups require the current generation.
const currentReport = "r.generation = w.generation AND w.mutation_id IS NULL"

func (p *Pool) reportRows(q bun.IDB) *bun.SelectQuery {
	return q.NewSelect().TableExpr("servers AS s").
		Join("JOIN server_work w ON w.server_id = s.id AND w.kind = ?", InventoryWork).
		Join("LEFT JOIN server_reports r").
		ColumnExpr("r.job_id IS NOT NULL AND NOT ("+currentReport+") AS pending").
		JoinOn("r.server_id = s.id AND w.report_hidden_by IS NULL").
		JoinOn("s.last_test_status IS DISTINCT FROM 'failed' AND s.target_key <> ''").
		JoinOn("r.completed_at > ? - ? AND r.completed_at <= ?", p.clockMicros(), ReportLifetime.Microseconds(), p.clockMicros())
}

// ReadServerReports fetches just the eligible publications needed for a zone
// lookup, without loading the environment summary or opening a census transaction.
func (p *Pool) ReadServerReports(ctx context.Context, env uuid.UUID, ids []uuid.UUID) ([]ObservedServer, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []ObservedServer
	err = p.reportRows(q).Column("s.id", "s.configuration_updated_at", "r.*").
		Where(currentReport).
		Where("s.environment_id = ? AND r.server_id IN (?)", env, bun.List(ids)).Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("read zone observations", err)
	}
	return rows, nil
}

// Grant checks must also see pending reports and reports that could become
// visible again if a zone mutation is rejected.
func (p *Pool) ReadGrantReports(ctx context.Context, env uuid.UUID, ids []uuid.UUID) ([]ObservedServer, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []ObservedServer
	err = q.NewSelect().TableExpr("server_reports r").
		Join("JOIN servers s ON s.id = r.server_id").
		Column("s.id", "s.configuration_updated_at", "r.*").
		Where("s.environment_id = ? AND r.server_id IN (?)", env, bun.List(ids)).Scan(ctx, &rows)
	return rows, queryError("read granted zone observations", err)
}

// SupersededReports checks the exact publications again after decryption.
// The job ID changes even on a periodic refresh of the same generation.
func (p *Pool) SupersededReports(ctx context.Context, env uuid.UUID, rows []ObservedServer) (map[uuid.UUID]bool, error) {
	type publication struct {
		ID      uuid.UUID
		JobID   int64
		Pending bool
	}
	expected := make(map[uuid.UUID]publication)
	for i := range rows {
		if rows[i].JobID > 0 {
			expected[rows[i].ID] = publication{rows[i].ID, rows[i].JobID, rows[i].Pending}
		}
	}
	if len(expected) == 0 {
		return nil, nil
	}
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var current []publication
	err = p.reportRows(q).Column("s.id", "r.job_id").
		Where("s.environment_id = ? AND s.id IN (?)", env, bun.List(slices.Collect(maps.Keys(expected)))).Scan(ctx, &current)
	if err != nil {
		return nil, queryError("check inventory publications", err)
	}
	for _, row := range current {
		if expected[row.ID] == row {
			delete(expected, row.ID)
		}
	}
	changed := make(map[uuid.UUID]bool, len(expected))
	for id := range expected {
		changed[id] = true
	}
	return changed, nil
}

// ReadCensus reads names, diagnostics, reports and activity at a single point
// in time. A nil server list includes every registration in the environment.
// Only the installation metric publisher requests all environments.
func (p *Pool) ReadCensus(ctx context.Context, environmentID uuid.UUID, serverIDs []uuid.UUID, days int) (CensusRows, error) {
	return p.readCensus(ctx, environmentID, serverIDs, days, nil)
}

// ReadMetricCensus rechecks eligibility and metadata on every tick. Each
// publication has a unique River job ID, so unchanged payloads can stay local.
func (p *Pool) ReadMetricCensus(ctx context.Context, known []int64) (CensusRows, error) {
	return p.readCensus(ctx, uuid.Nil, nil, 0, known)
}

func (p *Pool) readCensus(ctx context.Context, environmentID uuid.UUID, serverIDs []uuid.UUID, days int, known []int64) (CensusRows, error) {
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
		servers := p.reportRows(queries).
			Column("s.id", "s.environment_id", "s.name", "s.provider_id", "s.discovered_daemon_type",
				"s.last_test_status", "s.last_test_code", "s.configuration_updated_at", "w.failures",
				"r.server_id", "r.job_id", "r.generation", "r.observed_at", "r.completed_at", "r.version", "r.nonce").
			Order("s.id")
		if len(known) == 0 {
			servers.Column("r.ciphertext")
		} else {
			servers.ColumnExpr("CASE WHEN r.job_id NOT IN (?) THEN r.ciphertext END AS ciphertext", bun.List(known))
		}
		if environmentID != uuid.Nil {
			environments.Where("id = ?", environmentID)
			servers.Where("s.environment_id = ?", environmentID)
		}
		if serverIDs != nil {
			servers.Where("s.id IN (?)", bun.List(serverIDs))
		}
		if err := environments.Scan(ctx, &view.Environments); err != nil {
			return queryError("read census environments", err)
		}
		if err := servers.Scan(ctx, &view.Servers); err != nil {
			return queryError("read server reports", err)
		}
		if environmentID != uuid.Nil && days > 0 {
			since := now.Truncate(24*time.Hour).AddDate(0, 0, 1-days)
			view.Days, err = p.dailyAuditEvents(ctx, since, environmentID)
		}
		return err
	})
	if err != nil {
		return CensusRows{}, err
	}
	return view, nil
}

// DiscardReport cannot remove a newer publication, even in the same generation.
func (p *Pool) DiscardReport(ctx context.Context, id uuid.UUID, jobID int64) error {
	queries, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = queries.NewDelete().Model((*ServerReport)(nil)).Where("server_id = ? AND job_id = ?", id, jobID).Exec(ctx)
	return queryError("discard DNS report", err)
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
	return queryError("expire DNS reports", err)
}
