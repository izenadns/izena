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
	ZoneReadLifetime = 10 * time.Second
	MaxZoneBytes     = 1 << 20
	maxCacheBytes    = 64 << 20
	maxZoneReads     = 1024
)

var ErrZoneReadBusy = errors.New("zone read temporarily unavailable")

// ZoneRead stores either a pending claim or a complete encrypted observation.
// Revision binds the connection configuration and connector build.
type ZoneRead struct {
	bun.BaseModel        `bun:"table:zone_cache"`
	ServerID             uuid.UUID
	ZoneKey              string
	ID                   uuid.UUID
	Revision             string
	Refreshing           bool
	StartedAt, ExpiresAt int64
	Nonce, Ciphertext    []byte
}

// A dispatch retires every affected claim before sending. The cache lock
// prevents a replacement from slipping in before its dispatch marker commits.
const pendingZoneDispatch = "EXISTS (" + activeTarget + " AND (d.zone_key = '' OR d.zone_key = ?))"

func (p *Pool) FindZoneRead(ctx context.Context, server uuid.UUID, key, revision string) (ZoneRead, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return ZoneRead{}, err
	}
	var row ZoneRead
	err = q.NewSelect().TableExpr("zone_cache c").Column("c.*").
		Where("c.server_id = ? AND c.zone_key = ? AND c.revision = ?", server, key, revision).
		Where("c.started_at <= ? AND c.expires_at > ?", p.clockMicros(), p.clockMicros()).
		Where("c.started_at > ? - ?", p.clockMicros(), ZoneReadLifetime.Microseconds()).
		Where("c.ciphertext IS NULL OR c.expires_at = c.started_at + ?", ZoneReadLifetime.Microseconds()).Scan(ctx, &row)
	if errors.Is(err, sql.ErrNoRows) {
		return ZoneRead{}, nil
	}
	return row, queryError("read cached zone", err)
}

// Serialize claims and capacity checks with dispatch invalidation. SQLite
// uses immediate transactions. No lock spans a provider call or wait.
func (p *Pool) cacheWrite(ctx context.Context, run func(context.Context, bun.Tx) error) error {
	// Queue local readers before checkout. A burst waiting on the same
	// advisory lock would otherwise occupy the whole pool. DNS writes
	// already hold a session and must be able to invalidate promptly.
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
			if err := p.execBound(ctx, "SELECT pg_advisory_xact_lock('zone_cache'::regclass::bigint)"); err != nil {
				return queryError("reserve zone cache capacity", err)
			}
		}
		return run(ctx, tx)
	})
}

// ClaimZoneRead returns the winning claim, or no ID when reuse is disabled.
// A forced read supersedes ordinary fills, but never cancels another refresh.
func (p *Pool) ClaimZoneRead(ctx context.Context, claim ZoneRead) (ZoneRead, error) {
	var row ZoneRead
	err := p.cacheWrite(ctx, func(ctx context.Context, tx bun.Tx) error {
		if !claim.Refreshing {
			existing, err := p.FindZoneRead(ctx, claim.ServerID, claim.ZoneKey, claim.Revision)
			if err != nil || existing.ID != uuid.Nil {
				row = existing
				return err
			}
		}
		// Lock the parent before replacing children, in the same order as
		// a cascading registration delete. Only a refresh retires aliases.
		active := tx.NewSelect().Model((*ZoneRead)(nil)).ColumnExpr("1").
			Where("zone_key = ? AND refreshing", claim.ZoneKey).
			Where("expires_at > ? AND started_at > ? - ?", p.clockMicros(), p.clockMicros(), ZoneReadLifetime.Microseconds())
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
		if refreshing || sending && !claim.Refreshing {
			return ErrZoneReadBusy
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
		n, err := tx.NewSelect().Model((*ZoneRead)(nil)).Count(ctx)
		if err != nil || n >= maxZoneReads {
			return queryError("count zone reads", err)
		}
		now, err := p.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			return ErrInvalidConfig
		}
		claim.StartedAt = now.UnixMicro()
		claim.ExpiresAt = now.Add(time.Until(deadline)).UnixMicro()
		_, err = tx.NewInsert().Model(&claim).Exec(ctx)
		row = claim
		return queryError("claim zone read", err)
	})
	return row, err
}

// A late fill can only update its own slot. Time spent waiting for River,
// reading provider pages and encrypting the reply consumes the same budget.
func (p *Pool) PublishZoneRead(ctx context.Context, row ZoneRead) (bool, error) {
	var published bool
	err := p.cacheWrite(ctx, func(ctx context.Context, tx bun.Tx) error {
		var used int
		if err := tx.NewSelect().Model((*ZoneRead)(nil)).ColumnExpr("COALESCE(SUM(length(ciphertext)), 0)").Scan(ctx, &used); err != nil {
			return queryError("measure zone cache", err)
		}
		if len(row.Ciphertext) > MaxZoneBytes || used+len(row.Ciphertext) > maxCacheBytes {
			return nil
		}
		expiry := row.StartedAt + ZoneReadLifetime.Microseconds()
		res, err := tx.NewUpdate().Model(&row).Set("nonce = ?, ciphertext = ?", row.Nonce, row.Ciphertext).
			Set("expires_at = ?", expiry).
			Where("id = ? AND ciphertext IS NULL", row.ID).
			Where("expires_at > ? AND ? > ?", p.clockMicros(), expiry, p.clockMicros()).Exec(ctx)
		if err != nil {
			return queryError("publish zone read", err)
		}
		n, err := res.RowsAffected()
		published = n == 1
		return err
	})
	return published, err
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

// Recheck the exact fill after authorization. Only the live owner can
// release its refresh reservation, in the same statement as delivery.
func (p *Pool) FinishZoneRead(ctx context.Context, id uuid.UUID, refresh bool) (time.Duration, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	var micros int64
	if refresh {
		err = q.NewUpdate().Model((*ZoneRead)(nil)).Set("refreshing = FALSE").
			Where("id = ? AND ciphertext IS NOT NULL", id).
			Returning("expires_at - ?", p.clockMicros()).Scan(ctx, &micros)
	} else {
		err = q.NewSelect().Model((*ZoneRead)(nil)).ColumnExpr("expires_at - ?", p.clockMicros()).
			Where("id = ? AND ciphertext IS NOT NULL", id).Scan(ctx, &micros)
	}
	if errors.Is(err, sql.ErrNoRows) || err == nil && (micros <= 0 || micros > ZoneReadLifetime.Microseconds()) {
		return 0, ErrServerChanged
	}
	return time.Duration(micros) * time.Microsecond, queryError("verify zone read", err)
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
