// Package jobs schedules control plane maintenance on the shared database.
package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/riverqueue/river"

	"github.com/izenadns/izena/internal/db"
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

func (w *authenticationWorker) Work(ctx context.Context, _ *river.Job[authenticationArgs]) (err error) {
	defer sanitizeFailure(&err, errAuthentication)
	return w.pool.CleanupAuthenticationMetadata(ctx, func(ctx context.Context) error {
		// A continuation must not collide with the running periodic job.
		_, err := w.queue.Insert(ctx, authenticationArgs{}, river.InsertOpts{Queue: controlQueue, MaxAttempts: 1})
		return err
	})
}
