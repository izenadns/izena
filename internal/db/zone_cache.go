package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

const (
	zoneReadLifetime = 10 * time.Second
	MaxZoneBytes     = 1 << 20
	maxCacheBytes    = 64 << 20
	maxZoneReads     = 1024
	cachePartitions  = 8
)

var ErrZoneReadBusy = errors.New("zone read temporarily unavailable")

// ZoneRead stores either a pending claim or a complete encrypted observation.
// Revision binds the connection configuration and connector build.
type ZoneRead struct {
	bun.BaseModel     `bun:"table:zone_cache"`
	ServerID          uuid.UUID
	ZoneKey           string
	ID                uuid.UUID
	Revision          string
	Refreshing        bool
	ExpiresAt         int64
	Nonce, Ciphertext []byte
}

// A dispatch retires every affected claim before sending. The cache lock
// prevents a replacement from slipping in before its dispatch marker commits.
const pendingZoneDispatch = "EXISTS (" + activeTarget + " AND (d.zone_key = '' OR d.zone_key = ?))"

func (p *Pool) liveZoneReads(q bun.IDB, key string) *bun.SelectQuery {
	return q.NewSelect().TableExpr("zone_cache c").
		Where("c.zone_key = ? AND c.expires_at > ?", key, p.clockMicros()).
		Where("c.expires_at <= ? + ?", p.clockMicros(), zoneReadLifetime.Microseconds())
}

func (p *Pool) FindZoneRead(ctx context.Context, server uuid.UUID, key, revision string) (ZoneRead, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return ZoneRead{}, err
	}
	var row ZoneRead
	err = p.liveZoneReads(q, key).Column("c.*").
		Where("c.server_id = ? AND c.revision = ?", server, revision).Scan(ctx, &row)
	if errors.Is(err, sql.ErrNoRows) {
		return ZoneRead{}, nil
	}
	return row, queryError("read cached zone", err)
}

// Serialize a zone across storage aliases. Only operations affecting multiple
// zones take the exclusive table-wide advisory lock.
// SQLite already serializes writes with immediate transactions.
func (p *Pool) cacheWrite(ctx context.Context, key string, run func(context.Context, bun.Tx) error) error {
	// DNS writes already hold a session and must be able to invalidate promptly.
	if p.engine == enginePostgres && p.lockScope(ctx) == nil {
		select {
		case p.cacheWriter <- struct{}{}:
			defer func() { <-p.cacheWriter }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return p.InTransaction(ctx, func(ctx context.Context) error {
		tx := p.transaction(ctx).sql
		if p.engine == enginePostgres {
			var err error
			if key == "" {
				err = p.execBound(ctx, "SELECT pg_advisory_xact_lock('zone_cache'::regclass::bigint)")
			} else {
				err = p.execBound(ctx, `SELECT pg_advisory_xact_lock('zone_cache'::regclass::int, hashtext($1))
					FROM pg_advisory_xact_lock_shared('zone_cache'::regclass::bigint)`, key)
			}
			if err != nil {
				return queryError("lock zone cache", err)
			}
		}
		return run(ctx, tx)
	})
}

func (p *Pool) cachePartition(tx bun.Tx, key string) (*bun.SelectQuery, int) {
	q := tx.NewSelect().Model((*ZoneRead)(nil))
	if p.engine != enginePostgres {
		return q, 1
	}
	return q.Where("(hashtext(zone_key) & ?) = (hashtext(?) & ?)", cachePartitions-1, key, cachePartitions-1), cachePartitions
}

// Enforce both budgets inside the reservation or publication transaction.
// If there is no safe victim, roll back instead of bypassing coordination.
func (p *Pool) trimZoneCache(ctx context.Context, tx bun.Tx, row ZoneRead) error {
	// Only reservations and publications can grow a partition. Lock it last,
	// before sampling usage, so an unrelated dispatch never waits on its budget.
	if p.engine == enginePostgres {
		if err := p.execBound(ctx, "SELECT pg_advisory_xact_lock('zone_cache'::regclass::int, hashtext($1) & $2)", row.ZoneKey, cachePartitions-1); err != nil {
			return queryError("lock zone cache capacity", err)
		}
	}
	usage, partitions := p.cachePartition(tx, row.ZoneKey)
	var count, size int
	if err := usage.ColumnExpr("COUNT(*), COALESCE(SUM(length(ciphertext)), 0)").Scan(ctx, &count, &size); err != nil {
		return queryError("measure zone cache", err)
	}
	count -= maxZoneReads / partitions
	size -= maxCacheBytes / partitions
	if count <= 0 && size <= 0 {
		return nil
	}

	// Never displace a live owner.
	candidates, _ := p.cachePartition(tx, row.ZoneKey)
	candidates.Column("id").ColumnExpr("COALESCE(length(ciphertext), 0) AS size").
		Where("id <> ?", row.ID).
		Where("expires_at <= ? OR ciphertext IS NOT NULL", p.clockMicros()).
		Order("expires_at", "id")
	if p.engine == enginePostgres {
		candidates.For("UPDATE SKIP LOCKED")
	}
	var entries []struct {
		ID   uuid.UUID
		Size int
	}
	if err := candidates.Scan(ctx, &entries); err != nil {
		return queryError("select expired or completed zone reads", err)
	}
	var ids []uuid.UUID
	for _, entry := range entries {
		ids = append(ids, entry.ID)
		count--
		size -= entry.Size
		if count <= 0 && size <= 0 {
			_, err := tx.NewDelete().Model((*ZoneRead)(nil)).Where("id IN (?)", bun.List(ids)).Exec(ctx)
			return queryError("evict zone reads", err)
		}
	}
	return ErrZoneReadBusy
}

// ClaimZoneRead returns the winning claim, or no ID when reuse is disabled.
// A forced read supersedes ordinary fills, but never cancels another refresh.
func (p *Pool) ClaimZoneRead(ctx context.Context, claim ZoneRead) (ZoneRead, error) {
	var row ZoneRead
	err := p.cacheWrite(ctx, claim.ZoneKey, func(ctx context.Context, tx bun.Tx) error {
		if !claim.Refreshing {
			existing, err := p.FindZoneRead(ctx, claim.ServerID, claim.ZoneKey, claim.Revision)
			if err != nil || existing.ID != uuid.Nil {
				row = existing
				return err
			}
		}
		// Lock the parent before replacing children, in the same order as
		// a cascading registration delete. Only a refresh retires aliases.
		active := p.liveZoneReads(tx, claim.ZoneKey).ColumnExpr("1").Where("c.refreshing")
		if claim.Refreshing {
			active.Where("server_id IN (?)", zoneAliases(tx, claim.ServerID))
		} else {
			active.Where("server_id = ?", claim.ServerID)
		}
		check := tx.NewSelect().TableExpr("servers s").Where("s.id = ?", claim.ServerID).
			ColumnExpr("EXISTS (?)", active).ColumnExpr(pendingZoneDispatch, p.clockMicros(), claim.ZoneKey).
			ColumnExpr("s.target_key <> '' AND s.last_test_status IS DISTINCT FROM 'failed'")
		if p.engine == enginePostgres {
			check.For("SHARE OF s")
		}
		var refreshing, sending, eligible bool
		if err := check.Scan(ctx, &refreshing, &sending, &eligible); errors.Is(err, sql.ErrNoRows) {
			return ErrServerChanged
		} else if err != nil {
			return queryError("check zone read availability", err)
		}
		if refreshing && !claim.Refreshing {
			return ErrServerChanged
		}
		if refreshing {
			return ErrZoneReadBusy
		}
		if sending && !claim.Refreshing {
			return ErrDispatchBusy
		}
		if claim.Refreshing {
			if err := p.InvalidateZoneReads(ctx, claim.ServerID, claim.ZoneKey); err != nil {
				return err
			}
		} else {
			if _, err := tx.NewDelete().Model((*ZoneRead)(nil)).Where("server_id = ? AND zone_key = ?", claim.ServerID, claim.ZoneKey).Exec(ctx); err != nil {
				return queryError("retire outdated zone read", err)
			}
		}
		if sending || !eligible {
			return nil
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			return ErrInvalidConfig
		}
		// Publication never extends a reservation's original lifetime.
		lifetime := min(time.Until(deadline), zoneReadLifetime)
		if err := tx.NewInsert().Model(&claim).
			Value("expires_at", "? + ?", p.clockMicros(), lifetime.Microseconds()).
			Returning("expires_at").Scan(ctx); err != nil {
			return queryError("claim zone read", err)
		}
		if err := p.trimZoneCache(ctx, tx, claim); err != nil {
			return err
		}
		row = claim
		return nil
	})
	return row, err
}

// Publish once, after authorization and inventory comparison. Until this
// update commits, other readers can only see a reservation.
func (p *Pool) PublishZoneRead(ctx context.Context, row ZoneRead, endpoint uuid.UUID, revision uint64) error {
	if len(row.Ciphertext) == 0 || len(row.Ciphertext) > MaxZoneBytes {
		return ErrZoneReadBusy
	}
	return p.cacheWrite(ctx, row.ZoneKey, func(ctx context.Context, tx bun.Tx) error {
		if err := p.checkRoute(ctx, tx, row.ServerID, endpoint, revision); err != nil {
			return err
		}
		var micros int64
		err := tx.NewUpdate().Model(&row).Set("nonce = ?, ciphertext = ?, refreshing = FALSE", row.Nonce, row.Ciphertext).
			Where("id = ? AND expires_at = ? AND ciphertext IS NULL", row.ID, row.ExpiresAt).
			Returning("expires_at - ?", p.clockMicros()).Scan(ctx, &micros)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrServerChanged
		}
		if err != nil {
			return queryError("publish zone read", err)
		}
		if micros <= 0 || micros > zoneReadLifetime.Microseconds() {
			// A slow live read is for its owner only. Roll back the payload.
			return ErrZoneReadBusy
		}
		return p.trimZoneCache(ctx, tx, row)
	})
}

func (p *Pool) ReleaseZoneRead(ctx context.Context, id uuid.UUID) (bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	res, err := q.NewDelete().Model((*ZoneRead)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return false, queryError("release zone read", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Recheck a cache hit after caller-specific authorization.
func (p *Pool) CheckZoneRead(ctx context.Context, row ZoneRead) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	live, err := p.liveZoneReads(q, row.ZoneKey).Where("c.id = ? AND c.ciphertext IS NOT NULL", row.ID).Exists(ctx)
	if err != nil {
		return queryError("verify zone read", err)
	}
	if !live {
		return ErrServerChanged
	}
	return nil
}

func zoneAliases(q bun.IDB, server uuid.UUID) *bun.SelectQuery {
	return q.NewSelect().TableExpr("servers s").Column("s.id").
		Join("JOIN servers origin ON s.provider_id = origin.provider_id AND s.target_key = origin.target_key").
		Where("origin.id = ?", server)
}

// InvalidateZoneReads retires the same zone across aliases, or the whole
// target when a write may affect more than one zone or its opaque identity.
func (p *Pool) InvalidateZoneReads(ctx context.Context, server uuid.UUID, key string) error {
	q, err := p.queries(ctx)
	if err != nil {
		return err
	}
	remove := q.NewDelete().Model((*ZoneRead)(nil)).Where("server_id IN (?)", zoneAliases(q, server))
	if key != "" {
		remove.Where("zone_key = ?", key)
	}
	_, err = remove.Exec(ctx)
	return queryError("invalidate zone reads", err)
}
