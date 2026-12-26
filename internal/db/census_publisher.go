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
