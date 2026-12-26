package db

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivermigrate"
	"github.com/riverqueue/river/rivertype"
)

func (p *Pool) riverSchema() string {
	if p.engine == enginePostgres {
		return schemaName
	}
	return ""
}

// River owns its migration history. Run under the same startup lock as Bun,
// before any process starts consuming work from this schema.
func (p *Pool) migrateRiver(ctx context.Context, database *sql.DB) error {
	driver := p.riverDriver(database, nil)
	migrator, err := rivermigrate.New(driver, &rivermigrate.Config{
		Schema: p.riverSchema(), Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		return err
	}
	// ExistingVersions also rejects revisions absent from this binary's bundle.
	if _, err := migrator.ExistingVersions(ctx); err != nil {
		return err
	}
	if _, err := migrator.Migrate(ctx, rivermigrate.DirectionUp, nil); err != nil {
		return err
	}
	validation, err := migrator.Validate(ctx, nil)
	if err != nil {
		return err
	}
	if !validation.OK {
		return ErrMigration
	}
	return nil
}

// JobQueue shares the application pool. PostgreSQL LISTEN sessions stay
// outside the pool used for locks and transactions.
type JobQueue struct {
	pool          *Pool
	config        river.Config
	client        *river.Client[*sql.Tx]
	listener      *pgxpool.Pool
	stopClient    context.CancelFunc
	scheduled     context.Context
	stopScheduled context.CancelFunc
}

func NewJobQueue(pool *Pool, config river.Config) *JobQueue {
	config.Schema = pool.riverSchema()
	// River may include raw dependency errors. Report only known failures at
	// the worker and application boundaries.
	config.Logger = slog.New(slog.DiscardHandler)
	return &JobQueue{pool: pool, config: config}
}

func (q *JobQueue) Start(ctx context.Context) error {
	database, err := q.pool.connection()
	if err != nil {
		return err
	}
	if q.pool.engine == enginePostgres {
		cfg := q.pool.config.Copy()
		cfg.MinConns, cfg.MinIdleConns, cfg.MaxConns = 0, 0, 1
		q.listener, err = pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			return NewError("open job listener", ErrStartup, err)
		}
	}
	driver := q.pool.riverDriver(database.DB, q.listener)
	// Set the client before starting consumers. A sweep can immediately
	// enqueue more work in its transaction.
	q.client, err = river.NewClient(driver, &q.config)
	if err == nil {
		// Start pings SQL and then keeps its context for the consumer's
		// lifetime. The startup budget must only bound the first part.
		startup, cancel := q.pool.StartupContext(ctx)
		defer cancel()
		lifetime, stop := context.WithCancel(ctx)
		q.stopClient = stop
		q.scheduled, q.stopScheduled = context.WithCancel(lifetime)
		expire := context.AfterFunc(startup, stop)
		err = q.client.Start(lifetime)
		expire()
		if startup.Err() != nil {
			err = startup.Err()
		}
		if err != nil {
			stop()
		}
	}
	if err != nil {
		return NewError("start job workers", ErrStartup, err)
	}
	return nil
}

// UntilDrain cancels scheduled work even while a claim or renewal waits on SQL.
func (q *JobQueue) UntilDrain(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(q.scheduled, cancel)
	return ctx, func() { stop(); cancel() }
}

// Stop scheduling before draining the background workers.
func (q *JobQueue) Drain(ctx context.Context) error {
	if q.client == nil {
		return nil
	}
	q.stopScheduled()
	return q.client.Stop(ctx)
}

func (q *JobQueue) Close(ctx context.Context) error {
	err := q.Drain(ctx)
	if err != nil {
		_ = q.client.StopAndCancel(ctx)
	}
	if q.stopClient != nil {
		q.stopClient()
	}
	if listener := q.listener; listener != nil {
		// pgxpool.Close waits for outstanding connections without a deadline.
		done := make(chan struct{})
		go func() {
			listener.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		}
	}
	return err
}

// Insert must run inside the same transaction that creates the work.
func (q *JobQueue) Insert(ctx context.Context, args river.JobArgs, opts river.InsertOpts) (int64, error) {
	tx := q.pool.transaction(ctx)
	if tx == nil || q.client == nil {
		return 0, ErrInvalidLock
	}
	ctx, cancel := q.pool.QueryContext(ctx)
	defer cancel()
	inserted, err := q.client.InsertTx(ctx, tx.sql.Tx, args, &opts)
	if err != nil {
		return 0, queryError("enqueue job", err)
	}
	return inserted.Job.ID, nil
}

// Waiting reports whether a job is still queued for delivery. It uses the
// caller's transaction so it can see jobs inserted before commit.
func (q *JobQueue) Waiting(ctx context.Context, id int64) (bool, error) {
	tx := q.pool.transaction(ctx)
	if tx == nil || q.client == nil {
		return false, ErrInvalidLock
	}
	ctx, cancel := q.pool.QueryContext(ctx)
	defer cancel()
	job, err := q.client.JobGetTx(ctx, tx.sql.Tx, id)
	if errors.Is(err, river.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, queryError("check queued work", err)
	}
	switch job.State {
	case rivertype.JobStateAvailable, rivertype.JobStateScheduled, rivertype.JobStatePending, rivertype.JobStateRetryable:
		return true, nil
	default:
		return false, nil
	}
}

// Ready requires a running local consumer and, on PostgreSQL, a writable
// primary.
func (q *JobQueue) Ready(ctx context.Context) bool {
	if q.client == nil {
		return false
	}
	select {
	case <-q.client.Stopped():
		return false
	default:
	}
	return q.pool.Ping(ctx) == nil
}
