package db

import (
	"context"
	"time"

	"github.com/uptrace/bun"
)

const cleanupBatch = 256

// CleanupAuthenticationMetadata runs one bounded pass. Repeated ticks and
// deliveries are harmless. A full batch and its continuation commit together.
func (p *Pool) CleanupAuthenticationMetadata(ctx context.Context, enqueue func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return p.InTransaction(ctx, func(ctx context.Context) error {
		if p.engine == enginePostgres {
			// River claims jobs individually. The transaction lock also excludes a
			// different job for this operation on another replica, without waiting.
			var acquired bool
			err := p.scanBound(ctx, "select pg_try_advisory_xact_lock(hashtextextended('izena:authentication-cleanup', 0))", nil, &acquired)
			if err != nil || !acquired {
				return queryError("reserve authentication cleanup", err)
			}
		}
		q := p.transaction(ctx).sql
		more := false
		for _, batch := range []struct {
			table, key, expiry string
			cutoff             bun.Safe
		}{
			{"login_states", "state_hash", "expires_at", p.statementTime()},
			{"sessions", "dex_session_id", "expires_at", p.statementTime()},
			{"authentication_admission", "bucket", "window_end", p.admissionCleanupCutoff()},
		} {
			rows := q.NewSelect().Table(batch.table).Column(batch.key).
				Where("? <= ?", bun.Ident(batch.expiry), batch.cutoff).
				Order(batch.expiry).Limit(cleanupBatch)
			if p.engine == enginePostgres {
				rows.For("UPDATE SKIP LOCKED")
			}
			result, err := q.NewDelete().Table(batch.table).Where("? IN (?)", bun.Ident(batch.key), rows).Exec(ctx)
			if err != nil {
				return queryError("clean expired "+batch.table, err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return queryError("count expired "+batch.table, err)
			}
			more = more || count == cleanupBatch
		}
		if more {
			return enqueue(ctx)
		}
		return nil
	})
}
