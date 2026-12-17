package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

const PublisherLease = 15 * time.Second

// TakePublisherLease acquires with epoch zero, or renews the exact grant.
// A lost lease must be acquired again with a new epoch.
func (p *Pool) TakePublisherLease(ctx context.Context, owner uuid.UUID, epoch int64) (int64, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	update := queries.NewUpdate().Table("census_publisher").Where("id = 1").
		Set("expires_at = ? + ?", p.clockMicros(), PublisherLease.Microseconds())
	if epoch == 0 {
		update.Set("owner = ?, epoch = epoch + 1", owner).Where("expires_at <= ?", p.clockMicros())
	} else {
		update.Where("owner = ? AND epoch = ? AND expires_at > ?", owner, epoch, p.clockMicros())
	}
	var granted int64
	if err := update.Returning("epoch").Scan(ctx, &granted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, queryError("acquire census publisher", err)
	}
	return granted, nil
}

func (p *Pool) ReleasePublisherLease(ctx context.Context, owner uuid.UUID, epoch int64) error {
	queries, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = queries.NewUpdate().Table("census_publisher").Set("owner = NULL, expires_at = 0").
		Where("id = 1 AND owner = ? AND epoch = ?", owner, epoch).Exec(ctx)
	return queryError("release census publisher", err)
}

// MetricLabelsNeeded lets a worker without a local exporter satisfy the
// installation's active publisher without permanently retaining zone labels.
func (p *Pool) MetricLabelsNeeded(ctx context.Context) (bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	needed, err := q.NewSelect().Table("census_publisher").Where("id = 1 AND expires_at > ?", p.clockMicros()).Exists(ctx)
	return needed, queryError("check inventory metric labels", err)
}

// RequestMetricLabels makes the next walk due without invalidating the
// existing counts. It cannot disturb a newer publication or an active write.
func (p *Pool) RequestMetricLabels(ctx context.Context, id uuid.UUID, jobID int64) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = q.NewUpdate().Model((*serverWork)(nil)).Set("due_at = 0").
		Where("server_id = ? AND kind = ? AND mutation_id IS NULL AND dirty_since = 0 AND due_at <> 0", id, InventoryWork).
		Where("EXISTS (SELECT 1 FROM server_reports r WHERE r.server_id = ? AND r.job_id = ? AND r.generation = server_work.generation)", id, jobID).Exec(ctx)
	return queryError("request inventory labels", err)
}
