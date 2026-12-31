package db

import (
	"context"
	"time"

	"github.com/uptrace/bun"
)

const cleanupBatch = 256

type cleanupTarget struct {
	table, key, order, condition string
	cutoff                       any
}

func (p *Pool) CleanupAuthenticationMetadata(ctx context.Context, enqueue func(context.Context) error) error {
	return p.cleanup(ctx, "authentication", enqueue,
		cleanupTarget{"login_states", "state_hash", "expires_at", "expires_at <= ?", p.statementTime()},
		cleanupTarget{"sessions", "dex_session_id", "expires_at", "expires_at <= ?", p.statementTime()},
		cleanupTarget{"authentication_admission", "bucket", "window_end", "window_end <= ?", p.admissionCleanupCutoff()},
	)
}

func (p *Pool) CleanupAuditEvents(ctx context.Context, retention time.Duration, enqueue func(context.Context) error) error {
	if retention <= 0 {
		return nil
	}
	now, err := p.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.cleanup(ctx, "audit", enqueue,
		cleanupTarget{"audit_events", "id", "created_at", "created_at < ?", p.dbTime(now.Add(-retention))},
	)
}

// A bounded pass and its continuation commit together. Each kind of cleanup
// can run on just one replica at a time, independently of other maintenance.
func (p *Pool) cleanup(ctx context.Context, kind string, enqueue func(context.Context) error, targets ...cleanupTarget) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return p.InTransaction(ctx, func(ctx context.Context) error {
		if p.engine == enginePostgres {
			var acquired bool
			err := p.scanBound(ctx, "select pg_try_advisory_xact_lock(hashtextextended($1, 0))", []any{"izena:" + kind + "-cleanup"}, &acquired)
			if err != nil || !acquired {
				return queryError("reserve "+kind+" cleanup", err)
			}
		}
		q := p.transaction(ctx).sql
		more := false
		for _, batch := range targets {
			rows := q.NewSelect().Table(batch.table).Column(batch.key).
				Where(batch.condition, batch.cutoff).
				Order(batch.order).Limit(cleanupBatch)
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
