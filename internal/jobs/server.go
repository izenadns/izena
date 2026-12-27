package jobs

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/server"
	"github.com/riverqueue/river"
)

type serverWorker struct {
	river.WorkerDefaults[serverArgs]
	pool          *db.Pool
	service       providerService
	reports       *census.Reports
	healthTimeout time.Duration
}

func (w *serverWorker) Timeout(job *river.Job[serverArgs]) time.Duration {
	if job.Args.Work == db.HealthWork {
		return max(time.Minute, w.healthTimeout+30*time.Second)
	}
	return 20 * time.Minute
}

func (w *serverWorker) Work(ctx context.Context, job *river.Job[serverArgs]) (err error) {
	defer sanitizeFailure(&err, errWork)
	a, ok, err := w.pool.ClaimServerWork(ctx, job.Args.ID, job.Args.Work, job.ID)
	if err != nil || !ok {
		return err
	}
	record, err := w.pool.ServerByID(ctx, a.ServerID)
	if errors.Is(err, db.ErrServerNotFound) {
		return nil
	}
	if err != nil || job.Queue != QueueName(string(a.Kind), record.ProviderID) {
		return errWork
	}

	var detail atomic.Pointer[context.CancelFunc]
	ctx, stop := w.renew(requestcontext.WithBackgroundWork(ctx), a, record.ProviderID, &detail)
	defer stop()
	// Reserve time to persist completed observations. Shutdown and lost
	// ownership still cancel both the provider read and its publication.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(w.Timeout(job))
	}
	walk, cancel := context.WithDeadline(ctx, deadline.Add(-min(5*time.Second, time.Until(deadline)/4)))
	if a.Kind == db.HealthWork {
		result := w.service.ProbeHealth(walk, record, w.healthTimeout)
		interrupted := walk.Err() != nil
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		persist, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		// In a group, the origin limiter holds back only the throttled
		// peer. Other origins must keep their normal probe cadence.
		if result.Deferred != nil && len(result.Members) <= 1 {
			return w.pool.DeferServerWork(persist, a, result.Deferred.RetryAfter)
		}
		return w.pool.CompleteServerWork(persist, a, server.DefaultHealthCheckInterval, false, func(ctx context.Context) error {
			// A standalone probe can spend the entire sweep waiting for a slot.
			if interrupted && len(result.Members) == 0 {
				return nil
			}
			return w.service.PersistHealth(ctx, record, result)
		})
	}
	if len(record.Members) > 0 {
		walk = requestcontext.WithSharedRoute(walk)
	}
	counts, stopCounts := context.WithCancel(walk)
	var checkpoint census.Checkpoint
	progress := server.InventoryProgress{
		Checkpoint: func(listing *server.ServerInventory) (context.Context, error) {
			saved, err := w.reports.Checkpoint(walk, &a, record.ConfigurationUpdatedAt, listing)
			if err != nil {
				return nil, err
			}
			checkpoint = saved
			if !a.ListingOnly {
				detail.Store(&stopCounts)
			}
			return counts, nil
		},
		SerialChanged: func(id string) error {
			return w.reports.Withdraw(ctx, a, &server.InventoryConflict{ID: id, CountsOnly: true})
		},
	}
	inventory, err := w.service.ReadServerInventory(walk, record, progress)
	timeout := errors.Is(walk.Err(), context.DeadlineExceeded)
	stopCounts()
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	var deferred *providerlimit.Deferred
	if errors.As(err, &deferred) {
		return w.pool.DeferServerWork(ctx, a, deferred.RetryAfter)
	}
	var conflict *server.InventoryConflict
	if errors.As(err, &conflict) {
		return w.reports.Withdraw(ctx, a, conflict)
	}
	if timeout && err != nil {
		err = context.DeadlineExceeded
	} else if err == nil {
		a.RetryAfter = inventory.RetryAfter
		err = w.reports.Publish(ctx, a, inventory, checkpoint)
	}
	if err == nil {
		return nil
	}
	// The application controls the next read. Retain the last eligible
	// observation and spread retries across registrations.
	slog.Default().Warn("DNS inventory unavailable", "server_id", record.ID)
	delay := min(census.DefaultInterval, (10*time.Second<<min(a.Failures, 5))+time.Duration(a.JobID%5000)*time.Millisecond)
	if err := w.pool.CompleteServerWork(ctx, a, delay, true, nil); err != nil {
		return err
	}
	if timeout {
		return errWork
	}
	return nil
}

func (w *serverWorker) renew(ctx context.Context, a db.ServerAttempt, provider string, detail *atomic.Pointer[context.CancelFunc]) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancel()
		ticker := time.NewTicker(db.WorkLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				ok, err := w.pool.RenewServerWork(ctx, a)
				if err != nil || !ok {
					return
				}
				if current := detail.Load(); current != nil {
					yield, err := w.pool.YieldInventory(ctx, provider, a)
					if err != nil {
						return
					}
					if yield {
						(*current)()
					}
				}
			}
		}
	}()
	return ctx, func() { cancel(); <-done }
}
