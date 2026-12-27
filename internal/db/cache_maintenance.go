package db

import (
	"context"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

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
