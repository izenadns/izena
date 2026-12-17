package db

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// A configuration change supersedes both probes and reports. A new diagnostic
// supersedes only inventory. Neither should inherit the previous retry floor.
func resetServerWork(ctx context.Context, queries bun.IDB, id uuid.UUID, inventoryOnly bool) error {
	update := queries.NewUpdate().Model((*serverWork)(nil)).
		Set("generation = generation + 1, job_id = 0, running = FALSE, lease_until = 0").
		Set("due_at = 0, periodic_at = 0, dirty_since = 0, last_end = 0, failures = 0, retry_at = 0").
		Where("server_id = ?", id)
	if inventoryOnly {
		// A diagnostics update during an in-flight write cannot unpause a walk.
		update.Where("kind = ? AND mutation_id IS NULL", InventoryWork)
	} else {
		update.Set("mutation_id = NULL")
	}
	_, err := update.Exec(ctx)
	return queryError("reschedule DNS work", err)
}

func (p *Pool) invalidateInventory(ctx context.Context, update *bun.UpdateQuery) error {
	const quiet, burst, cooldown = 5 * time.Second, 30 * time.Second, 15 * time.Second
	least, greatest := bun.Safe("LEAST"), bun.Safe("GREATEST")
	if p.engine == engineSQLite {
		least, greatest = "min", "max"
	}
	// The first dirty time caps debounce across a burst. Periodic work can
	// satisfy the same demand earlier. A failed walk retains its retry floor.
	now := p.clockMicros()
	_, err := update.
		Set("generation = generation + 1, job_id = 0, running = FALSE, lease_until = 0, mutation_id = NULL").
		Set("dirty_since = COALESCE(NULLIF(dirty_since, 0), ?)", now).
		Set(`due_at = ?(periodic_at, ?(last_end + ?, ?(? + ?, COALESCE(NULLIF(dirty_since, 0), ?) + ?)))`,
			least, greatest, cooldown.Microseconds(), least, now, quiet.Microseconds(), now, burst.Microseconds()).
		Where("kind = ?", InventoryWork).Exec(ctx)
	return queryError("invalidate provider inventory", err)
}

// RefreshMissingZone only supersedes the exact report used for the grant hint.
func (p *Pool) RefreshMissingZone(ctx context.Context, id uuid.UUID, jobID int64) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	ids := q.NewSelect().TableExpr("server_reports r").Column("r.server_id").
		Where("r.server_id = ? AND r.job_id = ?", id, jobID)
	return p.invalidateInventory(ctx, q.NewUpdate().Model((*serverWork)(nil)).Where("mutation_id IS NULL AND server_id IN (?)", ids))
}
