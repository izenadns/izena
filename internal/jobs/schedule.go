// Package jobs schedules control plane maintenance on the shared database.
package jobs

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
)

const controlQueue = "izena_control_v1"

// New always installs control-plane cleanup. Workloads add their queues and
// identify the workers that must stop scheduling when the application drains.
func New(pool *db.Pool, metrics *observability.Metrics, auditRetention time.Duration, configure ...func(*river.Config) []string) *db.JobQueue {
	workers := river.NewWorkers()
	cleanup := &authenticationWorker{pool: pool}
	river.AddWorker(workers, cleanup)
	settings := river.Config{
		Workers:       workers,
		Queues:        map[string]river.QueueConfig{controlQueue: {MaxWorkers: 1}},
		FetchCooldown: 100 * time.Millisecond,
		PeriodicJobs:  []*river.PeriodicJob{periodicCleanup(authenticationArgs{}, controlQueue, authenticationInterval)},
	}
	scheduled := []string{(authenticationArgs{}).Kind()}
	audit := &auditWorker{pool: pool, retention: auditRetention}
	if auditRetention > 0 {
		river.AddWorker(workers, audit)
		settings.Queues[auditQueue] = river.QueueConfig{MaxWorkers: 1}
		settings.PeriodicJobs = append(settings.PeriodicJobs, periodicCleanup(auditArgs{}, auditQueue, time.Hour))
		scheduled = append(scheduled, auditQueue)
	}
	for _, register := range configure {
		scheduled = append(scheduled, register(&settings)...)
	}
	settings.Middleware = []rivertype.Middleware{river.WorkerMiddlewareFunc(func(ctx context.Context, job *rivertype.JobRow, next func(context.Context) error) error {
		if slices.Contains(scheduled, job.Kind) {
			var cancel context.CancelFunc
			ctx, cancel = cleanup.queue.UntilDrain(ctx)
			defer cancel()
		}
		start := time.Now()
		err := next(ctx)
		if metrics != nil && job.AttemptedAt != nil {
			metrics.ObserveJob(ctx, job.Queue, job.AttemptedAt.Sub(job.CreatedAt), time.Since(start), err != nil)
		}
		return err
	})}
	cleanup.queue = db.NewJobQueue(pool, settings)
	audit.queue = cleanup.queue
	return cleanup.queue
}

func periodicCleanup(args river.JobArgs, queue string, interval time.Duration) *river.PeriodicJob {
	return river.NewPeriodicJob(river.PeriodicInterval(interval), func() (river.JobArgs, *river.InsertOpts) {
		// A leadership change may schedule the same tick again.
		return args, &river.InsertOpts{Queue: queue, MaxAttempts: 1, UniqueOpts: river.UniqueOpts{ByPeriod: interval}}
	}, &river.PeriodicJobOpts{ID: args.Kind(), RunOnStart: true})
}

// River persists worker errors and panics. Never copy a dependency's message
// into the job history.
func sanitizeFailure(err *error, failure error) {
	if recover() != nil || *err != nil {
		slog.Default().Warn(failure.Error())
		*err = failure
	}
}
