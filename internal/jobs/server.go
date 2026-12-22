package jobs

import (
	"context"
	"errors"
	"log/slog"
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
	if err != nil || job.Queue != queueName(a.Kind, record.ProviderID) {
		return errWork
	}

	ctx, stop := w.renew(requestcontext.WithBackgroundWork(ctx), a)
	defer stop()
	if a.Kind == db.HealthWork {
		result := w.service.ProbeHealth(ctx, record, w.healthTimeout)
		if ctx.Err() != nil {
			return nil
		}
		persist, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if result.Deferred != nil {
			return w.pool.DeferServerWork(persist, a, result.Deferred.RetryAfter)
		}
		return w.pool.CompleteServerWork(persist, a, server.DefaultHealthCheckInterval, false, func(ctx context.Context) error {
			return w.service.PersistHealth(ctx, record, result)
		})
	}
	// Reserve a small part of River's deadline for recording a timed-out
	// walk. Shutdown and lost ownership still cancel both operations.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(w.Timeout(job))
	}
	walk, cancel := context.WithDeadline(ctx, deadline.Add(-min(2*time.Second, time.Until(deadline)/4)))
	inventory, err := w.service.ReadServerInventory(walk, record)
	timeout := errors.Is(walk.Err(), context.DeadlineExceeded)
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	var deferred *providerlimit.Deferred
	if errors.As(err, &deferred) {
		return w.pool.DeferServerWork(ctx, a, deferred.RetryAfter)
	}
	if timeout {
		err = context.DeadlineExceeded
	} else if err == nil {
		err = w.reports.Publish(ctx, a, record.ConfigurationUpdatedAt, inventory)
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

func (w *serverWorker) renew(ctx context.Context, a db.ServerAttempt) (context.Context, func()) {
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
			}
		}
	}()
	return ctx, func() { cancel(); <-done }
}
