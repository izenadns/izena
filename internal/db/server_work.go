package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type WorkKind string

const (
	HealthWork    WorkKind = "health"
	InventoryWork WorkKind = "inventory"
	WorkLease              = 30 * time.Second
)

type serverWork struct {
	bun.BaseModel `bun:"table:server_work,alias:server_work"`
	ServerID      uuid.UUID `bun:",pk"`
	Kind          WorkKind  `bun:",pk"`
	JobID         int64
	Running       bool
}

func (p *Pool) createServerWork(ctx context.Context, id uuid.UUID) error {
	queries, err := p.queries(ctx)
	if err != nil {
		return err
	}
	rows := []serverWork{{ServerID: id, Kind: HealthWork}, {ServerID: id, Kind: InventoryWork}}
	_, err = queries.NewInsert().Model(&rows).Column("server_id", "kind").Exec(ctx)
	if err != nil {
		return queryError("schedule DNS connection", err)
	}
	return nil
}

// A reservation and its River job commit together. The job ID identifies a
// single attempt. A superseding structural change clears that ID.
type ServerAttempt struct {
	ServerID  uuid.UUID
	Kind      WorkKind
	JobID     int64
	Revision  int64
	StartedAt int64
	Failures  int
	// Captured at claim, before any provider observations.
	Requested    int64
	ListingOnly  bool
	Checkpoint   []byte
	RetryAfter   time.Duration
	ConfiguredAt time.Time
}

const activeTarget = `SELECT 1 FROM dns_dispatch_targets d
	WHERE d.provider_id = s.provider_id AND d.target_key = s.target_key AND d.deadline > ?`

// Notify and rectify suppress zone reuse, but leave census and browser
// inventory revisions alone.
const inventoryWrite = "d.effect <> 'maintenance'"
const pendingTargetWrite = "EXISTS (" + activeTarget + " AND " + inventoryWrite + ")"
const pendingCatalogWrite = "EXISTS (" + activeTarget + " AND d.effect NOT IN ('counts', 'maintenance'))"

func (p *Pool) ReserveServerWork(ctx context.Context, kind WorkKind, provider string, enqueue func(context.Context, uuid.UUID, int64) (int64, error)) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		queries, err := p.queries(ctx)
		if err != nil {
			return err
		}
		const maxOutstanding = 128
		if p.engine == enginePostgres {
			// SKIP LOCKED separates registrations, but overlapping sweeps
			// still share a single reservation budget for this queue.
			var acquired bool
			err := queries.NewSelect().ColumnExpr("pg_try_advisory_xact_lock(hashtextextended(?, 0))",
				"izena:work:"+string(kind)+":"+provider).Scan(ctx, &acquired)
			if err != nil || !acquired {
				return queryError("reserve DNS queue budget", err)
			}
		}
		var due []serverWork
		selectDue := queries.NewSelect().Model(&due).Column("server_id", "job_id", "running").
			Join("JOIN servers s ON s.id = server_work.server_id").
			Where("kind = ? AND s.provider_id = ?", kind, provider).
			Where("retry_at <= ? AND lease_until <= ?", p.clockMicros(), p.clockMicros()).
			OrderExpr("(job_id > 0) DESC").Order("due_at", "server_id").Limit(maxOutstanding)
		if kind == InventoryWork {
			selectDue.Where("s.target_key <> '' AND s.last_test_status IS DISTINCT FROM 'failed'").
				Where("NOT "+pendingCatalogWrite, p.clockMicros()).
				Where(`(requested > 0 OR due_at <= ? OR NOT EXISTS
					(SELECT 1 FROM server_reports r WHERE r.server_id = server_work.server_id))`, p.clockMicros())
		} else {
			selectDue.Where("due_at <= ?", p.clockMicros())
		}
		if p.engine == enginePostgres {
			selectDue.For("UPDATE OF server_work SKIP LOCKED")
		}
		if err := selectDue.Scan(ctx); err != nil {
			return queryError("list due DNS work", err)
		}
		if len(due) == 0 {
			return nil
		}
		// Waiting jobs can still be claimed after lease expiry. Service
		// replacements first so a full queue can recover dead workers.
		active, err := queries.NewSelect().Model((*serverWork)(nil)).
			Join("JOIN servers s ON s.id = server_work.server_id").
			Where("kind = ? AND s.provider_id = ?", kind, provider).
			Where("job_id > 0").Count(ctx)
		if err != nil {
			return queryError("count outstanding DNS work", err)
		}
		for _, row := range due {
			if row.JobID == 0 {
				if active >= maxOutstanding {
					break
				}
				active++
			}
			previous := row.JobID
			if row.Running {
				previous = 0
			}
			id, err := enqueue(ctx, row.ServerID, previous)
			if err != nil {
				return err
			}
			_, err = queries.NewUpdate().Model((*serverWork)(nil)).
				Set("job_id = ?, running = FALSE, lease_until = ? + ?", id, p.clockMicros(), WorkLease.Microseconds()).
				Where("server_id = ? AND kind = ?", row.ServerID, kind).Exec(ctx)
			if err != nil {
				return queryError("reserve DNS work", err)
			}
		}
		return nil
	})
}

func (p *Pool) ClaimServerWork(ctx context.Context, id uuid.UUID, kind WorkKind, jobID int64) (ServerAttempt, bool, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return ServerAttempt{}, false, err
	}
	attempt := ServerAttempt{ServerID: id, Kind: kind, JobID: jobID}
	err = queries.NewUpdate().Model((*serverWork)(nil)).
		Set("running = TRUE, lease_until = ? + ?", p.clockMicros(), WorkLease.Microseconds()).
		Where("server_id = ? AND kind = ? AND job_id = ? AND job_id > 0 AND NOT running", id, kind, jobID).
		Returning("revision, requested, failures, ? AS started_at, due_at > ? AS listing_only", p.clockMicros(), p.clockMicros()).Scan(ctx, &attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return ServerAttempt{}, false, nil
	}
	if err != nil {
		return ServerAttempt{}, false, queryError("claim DNS work", err)
	}
	return attempt, true, nil
}

func (p *Pool) currentAttempt(queries bun.IDB, a ServerAttempt) *bun.UpdateQuery {
	return queries.NewUpdate().Model((*serverWork)(nil)).
		Where("server_id = ? AND kind = ? AND job_id = ?", a.ServerID, a.Kind, a.JobID).
		Where("running AND lease_until > ?", p.clockMicros())
}

// InventoryBusyKeys names dispatches still in flight before counting.
// Dispatches beginning after the claim also carry newer per-key marks.
func (p *Pool) InventoryBusyKeys(ctx context.Context, id uuid.UUID) ([]string, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var keys []string
	err = p.activeDispatches(q, id).Column("d.zone_key").Where(inventoryWrite).Scan(ctx, &keys)
	return keys, queryError("check inventory dispatches", err)
}

func (p *Pool) RenewServerWork(ctx context.Context, a ServerAttempt) (bool, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	res, err := p.currentAttempt(queries, a).Set("lease_until = ? + ?", p.clockMicros(), WorkLease.Microseconds()).Exec(ctx)
	if err != nil {
		return false, queryError("renew DNS work", err)
	}
	n, err := res.RowsAffected()
	return n == 1, queryError("renew DNS work", err)
}

// CompleteServerWork publishes only while the attempt still holds its lease.
// The publication and the next due time roll back together.
func (p *Pool) CompleteServerWork(ctx context.Context, a ServerAttempt, delay time.Duration, failed bool, publish func(context.Context) error) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		queries, err := p.queries(ctx)
		if err != nil {
			return err
		}
		if a.Kind == HealthWork {
			if err := p.lockStorageAliases(ctx, a.ServerID); err != nil {
				return err
			}
		} else if p.engine == enginePostgres {
			// Registration changes lock the parent before updating its work rows.
			var id uuid.UUID
			err := queries.NewSelect().Table("servers").Column("id").Where("id = ?", a.ServerID).For("NO KEY UPDATE").Scan(ctx, &id)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return queryError("check DNS registration", err)
			}
		}
		end := p.clockMicros()
		finish := p.currentAttempt(queries, a).
			Set("running = FALSE, job_id = 0, lease_until = 0")
		if !a.ConfiguredAt.IsZero() {
			finish.Where("EXISTS (SELECT 1 FROM servers s WHERE s.id = server_work.server_id AND s.configuration_updated_at = ?)", p.dbTime(a.ConfiguredAt))
		}
		if a.Checkpoint != nil && !failed {
			finish.Where("EXISTS (SELECT 1 FROM server_reports r WHERE r.server_id = server_work.server_id AND r.nonce = ? AND r.job_id = ?)", a.Checkpoint, a.JobID)
		}
		switch {
		case failed:
			finish.Set("retry_at = ? + ?", end, delay.Microseconds())
			if a.Checkpoint == nil {
				finish.Set("failures = failures + 1")
			}
		case a.Kind == HealthWork:
			// Stay on the nominal cadence after slow probes, skipping missed slots.
			period := delay.Microseconds()
			finish.Set(`due_at = CASE WHEN due_at = 0 THEN ? + ? ELSE due_at + ((? - due_at) / ? + 1) * ? END`, end, period, end, period, period)
		default:
			// Only a completed periodic pass advances the sampling deadline.
			// Listing requests that arrived after the claim remain outstanding.
			finish.Set("due_at = ? + ?, failures = 0", end, delay.Microseconds())
			if a.RetryAfter > 0 {
				finish.Set("retry_at = ? + ?", end, a.RetryAfter.Microseconds())
			} else {
				finish.Set("retry_at = 0")
			}
		}
		res, err := finish.Exec(ctx)
		if err != nil {
			return queryError("complete DNS work", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return queryError("complete DNS work", err)
		}
		if n == 0 || failed {
			return nil
		}
		return publish(ctx)
	})
}

// InventoryRevision changes only when known DNS demand or visibility changes.
// Routine renewal, job replacement and lease extension leave it stable.
type InventoryRevision struct {
	ServerID   uuid.UUID
	Revision   int64
	Suppressed bool
}

func (p *Pool) InventoryRevisions(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]InventoryRevision, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []InventoryRevision
	err = q.NewSelect().TableExpr("server_work w").Column("w.server_id", "w.revision").
		Join("JOIN servers s ON s.id = w.server_id").
		ColumnExpr("("+pendingTargetWrite+") AS suppressed", p.clockMicros()).
		Where("w.kind = ? AND w.server_id IN (?)", InventoryWork, bun.List(ids)).Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("read inventory revisions", err)
	}
	result := make(map[uuid.UUID]InventoryRevision, len(rows))
	for _, row := range rows {
		result[row.ServerID] = row
	}
	return result, nil
}

// DeferServerWork releases just this claim. Throttling is neither a failed
// probe nor an inventory publication and does not clear pending changes.
func (p *Pool) DeferServerWork(ctx context.Context, a ServerAttempt, delay time.Duration) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = p.currentAttempt(q, a).Set("running = FALSE, job_id = 0, lease_until = 0, retry_at = ? + ?", p.clockMicros(), delay.Microseconds()).Exec(ctx)
	return queryError("defer DNS work", err)
}

// Yield the superseded detail pass for a newer explicit request. When a
// different registration is waiting, only the newest detail pass yields.
func (p *Pool) YieldInventory(ctx context.Context, provider string, a ServerAttempt) (bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	var yield bool
	err = q.NewSelect().TableExpr("server_work w").Join("JOIN servers s ON s.id = w.server_id").
		Where("w.kind = ? AND w.job_id > 0 AND s.provider_id = ?", InventoryWork, provider).
		ColumnExpr(`COUNT(*) FILTER (WHERE w.job_id = ? AND w.requested > 0) > 0
			OR (COALESCE(MAX(w.job_id) FILTER (WHERE w.running) = ?, FALSE)
			AND COUNT(*) FILTER (WHERE NOT w.running) > 0)`, a.JobID, a.JobID).Scan(ctx, &yield)
	return yield, queryError("check waiting inventory listings", err)
}
