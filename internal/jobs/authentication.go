// Package jobs schedules control plane maintenance and DNS work on the shared database.
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/riverqueue/river"
)

const authenticationInterval = 15 * time.Second

var errAuthentication = errors.New("authentication cleanup failed")

type authenticationArgs struct{}

func (authenticationArgs) Kind() string { return "izena_authentication_cleanup_v1" }

type authenticationWorker struct {
	river.WorkerDefaults[authenticationArgs]
	pool  *db.Pool
	queue *db.JobQueue
}

func authenticationCleanup() *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(authenticationInterval), func() (river.JobArgs, *river.InsertOpts) {
		// A leadership change may schedule the same tick again.
		return authenticationArgs{}, &river.InsertOpts{Queue: controlQueue, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByPeriod: authenticationInterval}}
	}, &river.PeriodicJobOpts{ID: authenticationArgs{}.Kind(), RunOnStart: true})
}

func (w *authenticationWorker) Work(ctx context.Context, _ *river.Job[authenticationArgs]) (err error) {
	defer sanitizeFailure(&err, errAuthentication)
	return w.pool.CleanupAuthenticationMetadata(ctx, func(ctx context.Context) error {
		// A continuation must not collide with the running periodic job.
		_, err := w.queue.Insert(ctx, authenticationArgs{}, river.InsertOpts{Queue: controlQueue, MaxAttempts: 1})
		return err
	})
}
