package jobs

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"

	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

const sweepInterval = 5 * time.Second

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

type sweepWorker struct {
	river.WorkerDefaults[sweepArgs]
	pool      *db.Pool
	queue     *db.JobQueue
	providers []string
}

type Config struct {
	AuditRetention time.Duration
	Providers      []string
	HealthTimeout  time.Duration
	ActionTimeout  time.Duration
	Key            secrets.MasterKey
	Metrics        *observability.Metrics
}

// Queue runs background jobs and coalesces cache maintenance per process.
type Queue struct {
	*db.JobQueue
	key     secrets.MasterKey
	flushes flushWindows
}

// NewDNS gives each connector its own share of the background worker capacity.
func NewDNS(pool *db.Pool, service providerService, reports *census.Reports, config Config) *Queue {
	sweep := &sweepWorker{pool: pool, providers: config.Providers}
	sweep.queue = New(pool, config.Metrics, config.AuditRetention, func(settings *river.Config) []string {
		workers := settings.Workers
		river.AddWorker(workers, sweep)
		river.AddWorker(workers, &serverWorker{pool: pool, service: service, reports: reports, healthTimeout: config.HealthTimeout})
		river.AddWorker(workers, &flushWorker{pool: pool, key: config.Key, servers: service, actionTimeout: config.ActionTimeout})
		queues := settings.Queues
		sweepKind := (sweepArgs{}).Kind()
		queues[sweepKind] = river.QueueConfig{MaxWorkers: 1}
		for _, provider := range config.Providers {
			queues[QueueName(string(db.HealthWork), provider)] = river.QueueConfig{MaxWorkers: 1}
			queues[QueueName(string(db.InventoryWork), provider)] = river.QueueConfig{MaxWorkers: 3}
			queues[QueueName("flush", provider)] = river.QueueConfig{MaxWorkers: 1}
		}
		periodic := river.NewPeriodicJob(river.PeriodicInterval(sweepInterval), func() (river.JobArgs, *river.InsertOpts) {
			return sweepArgs{}, &river.InsertOpts{Queue: sweepKind, MaxAttempts: 1}
		}, &river.PeriodicJobOpts{ID: sweepKind, RunOnStart: true})
		settings.PeriodicJobs = append(settings.PeriodicJobs, periodic)
		return []string{sweepKind, (serverArgs{}).Kind()}
	})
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
				return w.queue.Insert(ctx, serverArgs{ID: id, Work: kind}, river.InsertOpts{Queue: QueueName(string(kind), provider), MaxAttempts: 1})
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
