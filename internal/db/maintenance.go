package db

import (
	"context"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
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

// SubmitCacheMaintenance reserves bounded capacity and inserts the job in a
// separate transaction. Only a committed insertion (or duplicate) returns true.
func (q *JobQueue) SubmitCacheMaintenance(ctx context.Context, queue string, args river.JobArgs) (bool, error) {
	if q.client == nil || q.pool.transaction(ctx) != nil || q.pool.lockScope(ctx) != nil {
		return false, ErrInvalidLock
	}
	var accepted bool
	err := q.pool.InTransaction(ctx, func(ctx context.Context) error {
		tx := q.pool.transaction(ctx)
		if q.pool.engine == enginePostgres {
			// A waiting transaction sees the previous submission at the next
			// statement. The caller bounds this wait with a short deadline.
			if _, err := tx.sql.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "izena:work:"+queue); err != nil {
				return queryError("reserve cache queue budget", err)
			}
		}
		const maxOutstanding = 128
		active, err := q.client.JobListTx(ctx, tx.sql.Tx, river.NewJobListParams().Queues(queue).States(
			rivertype.JobStateAvailable, rivertype.JobStateScheduled, rivertype.JobStatePending,
			rivertype.JobStateRetryable, rivertype.JobStateRunning,
		).First(maxOutstanding))
		if err != nil {
			return queryError("check cache queue capacity", err)
		}
		if len(active.Jobs) >= maxOutstanding {
			return nil
		}
		_, err = q.Insert(ctx, args, river.InsertOpts{
			Queue: queue, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByArgs: true},
		})
		accepted = err == nil
		return err
	})
	return accepted && err == nil, err
}
