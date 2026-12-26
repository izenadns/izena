package db

import (
	"context"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// A configuration change supersedes both probes and reports. A new diagnostic
// supersedes only inventory. Neither should inherit the previous retry floor.
func resetServerWork(ctx context.Context, queries bun.IDB, id uuid.UUID, inventoryOnly bool) error {
	update := queries.NewUpdate().Model((*serverWork)(nil)).
		Set("revision = revision + 1, job_id = 0, running = FALSE, lease_until = 0").
		Set("failures = 0, retry_at = 0").
		Where("server_id = ?", id)
	if inventoryOnly {
		update.Where("kind = ?", InventoryWork)
	} else {
		update.Set("due_at = 0")
	}
	if _, err := update.Exec(ctx); err != nil {
		return queryError("reschedule DNS work", err)
	}
	if _, err := queries.NewDelete().Model((*ZoneRead)(nil)).Where("server_id = ?", id).Exec(ctx); err != nil {
		return queryError("clear old connection reads", err)
	}
	// A different connection must never inherit the old observation.
	_, err := queries.NewDelete().Model((*ServerReport)(nil)).Where("server_id = ?", id).Exec(ctx)
	return queryError("clear old inventory", err)
}

// Wait for any publisher before checking the report ID. On PostgreSQL a
// subquery in a blocked UPDATE still sees the pre-publication snapshot.
func (p *Pool) withInventoryLock(ctx context.Context, id uuid.UUID, run func(context.Context, bun.Tx) error) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		q := p.transaction(ctx).sql
		if p.engine == enginePostgres {
			if err := p.execBound(ctx, "SELECT 1 FROM server_work WHERE server_id = $1 AND kind = $2 FOR UPDATE", id, InventoryWork); err != nil {
				return queryError("lock inventory work", err)
			}
		}
		return run(ctx, q)
	})
}

// A trusted survivor keeps the last catalog. Retire stored results, but keep
// empty claims so a live read can fail over. Publication rechecks the
// selected route under the registration lock.
func recheckServerWork(ctx context.Context, q bun.IDB, id uuid.UUID) error {
	if _, err := q.NewUpdate().Model((*serverWork)(nil)).
		Set("job_id = 0, running = FALSE, lease_until = 0").
		Where("server_id = ? AND kind = ?", id, InventoryWork).Exec(ctx); err != nil {
		return queryError("cancel affected inventory", err)
	}
	_, err := q.NewDelete().Model((*ZoneRead)(nil)).Where("server_id = ? AND ciphertext IS NOT NULL", id).Exec(ctx)
	return queryError("retire affected zone results", err)
}

// RequestZoneRefresh leaves retry floors and running walks intact. Requests
// preceding the same claim share one listing, including after worker loss.
// A nil selection denotes whole-environment access, as in ReadCensus.
func (p *Pool) RequestZoneRefresh(ctx context.Context, env uuid.UUID, ids []uuid.UUID) error {
	if ids != nil && len(ids) == 0 {
		return nil
	}
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	// Offline registrations retain demand. Only the scheduler decides
	// whether a validated route can perform the requested listing.
	targets := q.NewSelect().Table("servers").Column("id").Where("environment_id = ?", env)
	if ids != nil {
		targets.Where("id IN (?)", bun.List(ids))
	}
	_, err = q.NewUpdate().Model((*serverWork)(nil)).
		Set("requested = requested + 1").
		Where("kind = ? AND server_id IN (?)", InventoryWork, targets).Exec(ctx)
	return queryError("request zone refresh", err)
}
