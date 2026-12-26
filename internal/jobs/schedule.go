// Package jobs schedules control plane maintenance and DNS work on the shared database.
package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

const (
	sweepInterval = 5 * time.Second
	controlQueue  = "izena_control_v1"
)

var errWork = errors.New("DNS background work failed")

type providerService interface {
	flushService
	ReadServerInventory(context.Context, db.ServerRecord, server.InventoryProgress) (server.ServerInventory, error)
	ProbeHealth(context.Context, db.ServerRecord, time.Duration) server.TestResult
	PersistHealth(context.Context, db.ServerRecord, server.TestResult) error
}

type sweepArgs struct{}

func (sweepArgs) Kind() string { return "izena_sweep_v1" }

type serverArgs struct {
	ID   uuid.UUID   `json:"server_id"`
	Work db.WorkKind `json:"work"`
}

func (serverArgs) Kind() string { return "izena_server_v1" }

// Leave familiar IDs readable in metrics. River limits queue names to 64
// bytes and allows only lowercase words with single separators. Reserve the
// hash- prefix so a literal connector ID cannot alias an encoded one.
var readableQueueID = regexp.MustCompile(`^[a-z0-9]+([-_][a-z0-9]+)*$`)

func queueName(kind db.WorkKind, provider string) string {
	prefix := "izena_" + string(kind) + "_v1_"
	if len(prefix)+len(provider) <= 64 && !strings.HasPrefix(provider, "hash-") && readableQueueID.MatchString(provider) {
		return prefix + provider
	}
	sum := sha256.Sum256([]byte(provider))
	return prefix + "hash-" + hex.EncodeToString(sum[:16])
}

type sweepWorker struct {
	river.WorkerDefaults[sweepArgs]
	pool      *db.Pool
	queue     *db.JobQueue
	providers []string
}

type Config struct {
	Providers     []string
	HealthTimeout time.Duration
	ActionTimeout time.Duration
	Key           secrets.MasterKey
	Metrics       *observability.Metrics
}

// Queue runs background jobs and coalesces cache maintenance per process.
type Queue struct {
	*db.JobQueue
	key     secrets.MasterKey
	flushes flushWindows
}

// New gives each connector its own share of the four background reactor slots.
func New(pool *db.Pool, service providerService, reports *census.Reports, config Config) *Queue {
	workers := river.NewWorkers()
	sweep := &sweepWorker{pool: pool, providers: config.Providers}
	river.AddWorker(workers, sweep)
	cleanup := &authenticationWorker{pool: pool}
	river.AddWorker(workers, cleanup)
	river.AddWorker(workers, &serverWorker{pool: pool, service: service, reports: reports, healthTimeout: config.HealthTimeout})
	river.AddWorker(workers, &flushWorker{pool: pool, key: config.Key, servers: service, actionTimeout: config.ActionTimeout})
	queues := map[string]river.QueueConfig{controlQueue: {MaxWorkers: 1}}
	for _, provider := range config.Providers {
		queues[queueName(db.HealthWork, provider)] = river.QueueConfig{MaxWorkers: 1}
		queues[queueName(db.InventoryWork, provider)] = river.QueueConfig{MaxWorkers: 3}
		queues[queueName("flush", provider)] = river.QueueConfig{MaxWorkers: 1}
	}
	periodic := river.NewPeriodicJob(river.PeriodicInterval(sweepInterval), func() (river.JobArgs, *river.InsertOpts) {
		return sweepArgs{}, &river.InsertOpts{Queue: controlQueue, MaxAttempts: 1}
	}, &river.PeriodicJobOpts{ID: "izena_sweep_v1", RunOnStart: true})
	settings := river.Config{
		Workers:       workers,
		Queues:        queues,
		FetchCooldown: 100 * time.Millisecond,
		PeriodicJobs:  []*river.PeriodicJob{periodic, authenticationCleanup()},
	}
	settings.Middleware = []rivertype.Middleware{river.WorkerMiddlewareFunc(func(ctx context.Context, job *rivertype.JobRow, next func(context.Context) error) error {
		switch job.Kind {
		case (sweepArgs{}).Kind(), (serverArgs{}).Kind(), (authenticationArgs{}).Kind():
			var cancel context.CancelFunc
			ctx, cancel = sweep.queue.UntilDrain(ctx)
			defer cancel()
		}
		start := time.Now()
		err := next(ctx)
		if config.Metrics != nil && job.AttemptedAt != nil {
			config.Metrics.ObserveJob(ctx, job.Queue, job.AttemptedAt.Sub(job.CreatedAt), time.Since(start), err != nil)
		}
		return err
	})}
	sweep.queue = db.NewJobQueue(pool, settings)
	cleanup.queue = sweep.queue
	return &Queue{JobQueue: sweep.queue, key: config.Key}
}

func (w *sweepWorker) Work(ctx context.Context, _ *river.Job[sweepArgs]) (err error) {
	defer sanitizeFailure(&err, errWork)
	for _, provider := range w.providers {
		for _, kind := range []db.WorkKind{db.HealthWork, db.InventoryWork} {
			err := w.pool.ReserveServerWork(ctx, kind, provider, func(ctx context.Context, id uuid.UUID, previous int64) (int64, error) {
				if previous > 0 {
					waiting, err := w.queue.Waiting(ctx, previous)
					if err != nil || waiting {
						return previous, err
					}
				}
				return w.queue.Insert(ctx, serverArgs{ID: id, Work: kind}, river.InsertOpts{Queue: queueName(kind, provider), MaxAttempts: 1})
			})
			if err != nil {
				return err
			}
		}
	}
	if err := w.pool.ExpireDNS(ctx); err != nil {
		return err
	}
	if err := w.pool.ExpireProviderBudgets(ctx); err != nil {
		return err
	}
	return w.pool.ExpireReports(ctx)
}

// River persists worker errors and panics. Never copy a dependency's message
// into the job history.
func sanitizeFailure(err *error, failure error) {
	if recover() != nil || *err != nil {
		slog.Default().Warn(failure.Error())
		*err = failure
	}
}
