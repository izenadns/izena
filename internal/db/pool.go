package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/db/connection"

	"github.com/izenadns/izena/internal/config"
	"github.com/uptrace/bun"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"go.opentelemetry.io/otel/trace"
)

var ErrDirectoryInUse = connection.ErrDirectoryInUse

type PoolStats struct{ Acquired, Idle int }

type Pool struct {
	engine                       connection.Engine
	directory                    string
	config                       *pgxpool.Config
	startupTimeout, queryTimeout time.Duration

	mu               sync.Mutex
	database         *bun.DB
	postgres         *pgxpool.Pool
	releaseDirectory func()
	closing          chan struct{}
	tracer           trace.Tracer
	transactions     map[*Transaction]struct{}
	sessions         map[*bun.Conn]struct{}
	sqliteLock       chan struct{}
	sqliteCallbacks  sync.WaitGroup
	dnsWriters       chan struct{}
	cacheWriter      chan struct{}
	activityWriter   chan struct{}
}

func NewPool(databaseURL string, cfg config.DatabaseConfig) (*Pool, error) {
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, err
	}
	p := &Pool{
		engine: connection.SQLite, directory: location.Directory,
		startupTimeout: cfg.StartupTimeout, queryTimeout: cfg.QueryTimeout,
		transactions: make(map[*Transaction]struct{}), sessions: make(map[*bun.Conn]struct{}),
	}
	if location.Engine == connection.PostgreSQL {
		settings, err := pgxpool.ParseConfig(databaseURL)
		if err != nil {
			return nil, NewError("configure", ErrInvalidURL, nil)
		}
		if cfg.MaxConns < 1 || cfg.MaxConns > 1<<31-1 || cfg.MinConns < 0 || cfg.MinConns > cfg.MaxConns ||
			cfg.ConnMaxLifetime <= 0 || cfg.ConnMaxIdleTime <= 0 {
			return nil, ErrInvalidConfig
		}
		settings.ConnConfig.RuntimeParams["search_path"] = "izena"
		settings.ConnConfig.RuntimeParams["standard_conforming_strings"] = "on"
		// Sensitive queries need server-side parameter binding even with a simple-protocol DSN.
		if settings.ConnConfig.DefaultQueryExecMode == pgx.QueryExecModeSimpleProtocol {
			settings.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeExec
		}
		settings.AfterConnect = func(_ context.Context, conn *pgx.Conn) error {
			if conn.PgConn().ParameterStatus("standard_conforming_strings") != "on" {
				return errors.New("PostgreSQL requires standard_conforming_strings=on")
			}
			return nil
		}
		settings.MaxConns = int32(cfg.MaxConns) //nolint:gosec // checked above
		settings.MinConns = int32(cfg.MinConns) //nolint:gosec // checked above
		settings.MaxConnLifetime = cfg.ConnMaxLifetime
		settings.MaxConnIdleTime = cfg.ConnMaxIdleTime
		p.engine, p.config = connection.PostgreSQL, settings
		// Bound cache contention before checkout. Keep most sessions
		// available for authorization and writes.
		p.cacheWriter = make(chan struct{}, min(4, max(1, cfg.MaxConns/3)))
		p.activityWriter = make(chan struct{}, 1)
		p.dnsWriters = make(chan struct{}, max(1, cfg.MaxConns-1))
	} else {
		p.sqliteLock = make(chan struct{}, 1)
	}
	if cfg.StartupTimeout <= 0 || cfg.QueryTimeout <= 0 {
		return nil, ErrInvalidConfig
	}
	return p, nil
}

func (p *Pool) StartupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, p.startupTimeout)
}

func (p *Pool) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.database != nil {
		return nil
	}
	if p.closing != nil {
		return NewError("start", ErrClosed, nil)
	}
	ctx, cancel := p.StartupContext(ctx)
	defer cancel()
	if p.engine == connection.SQLite {
		lock, err := connection.LockDirectory(p.directory)
		if err != nil {
			kind := ErrStartup
			if errors.Is(err, ErrDirectoryInUse) {
				kind = ErrDirectoryInUse
			}
			return NewError("lock SQLite directory", kind, err)
		}
		database, err := connection.Open(ctx, p.directory, connection.ApplicationFile)
		if err != nil {
			lock()
			return NewError("open SQLite", ErrStartup, err)
		}
		p.database, p.releaseDirectory = p.bunDB(database), lock
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, p.config.Copy())
	if err != nil {
		return NewError("start PostgreSQL", ErrStartup, err)
	}
	database := stdlib.OpenDBFromPool(pool)
	for backoff := 50 * time.Millisecond; ; backoff = min(2*backoff, time.Second) {
		if err := database.PingContext(ctx); err == nil {
			p.database, p.postgres = p.bunDB(database), pool
			return nil
		}
		if err := wait(ctx, backoff); err != nil {
			_ = database.Close()
			pool.Close()
			return NewError("start PostgreSQL", ErrStartup, err)
		}
	}
}

func (p *Pool) Close(ctx context.Context) error {
	p.mu.Lock()
	done := p.closing
	if p.database != nil {
		database, postgres, release := p.database, p.postgres, p.releaseDirectory
		p.database, p.postgres, p.releaseDirectory = nil, nil, nil
		done = make(chan struct{})
		p.closing = done
		go p.closeDatabase(context.WithoutCancel(ctx), database, postgres, release, done)
	}
	p.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		go p.closeSessions(context.WithoutCancel(ctx), done)
		return NewError("close", ErrClosed, ctx.Err())
	}
}

func (p *Pool) closeDatabase(ctx context.Context, database *bun.DB, postgres *pgxpool.Pool, release func(), done chan struct{}) {
	if postgres == nil {
		p.closeSessions(ctx, done)
	}
	_ = database.Close()
	if postgres != nil {
		postgres.Close()
	}
	if release != nil {
		p.sqliteCallbacks.Wait()
		release()
	}
	p.mu.Lock()
	p.closing = nil
	close(done)
	p.mu.Unlock()
}

func (p *Pool) closeSessions(ctx context.Context, done chan struct{}) {
	p.mu.Lock()
	if p.closing != done {
		p.mu.Unlock()
		return
	}
	txs := make([]*Transaction, 0, len(p.transactions))
	for tx := range p.transactions {
		txs = append(txs, tx)
	}
	sessions := make([]*bun.Conn, 0, len(p.sessions))
	for conn := range p.sessions {
		sessions = append(sessions, conn)
	}
	p.mu.Unlock()
	for _, tx := range txs {
		_ = tx.Rollback(ctx)
	}
	for _, conn := range sessions {
		discardConnection(conn)
	}
}

func (p *Pool) connection() (*bun.DB, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.database == nil {
		return nil, NewError("get connection", ErrClosed, nil)
	}
	return p.database, nil
}

func (p *Pool) Ping(ctx context.Context) error {
	database, err := p.connection()
	if err != nil {
		return err
	}
	p.mu.Lock()
	tracer := p.tracer
	p.mu.Unlock()
	if tracer != nil {
		var span trace.Span
		ctx, span = tracer.Start(ctx, "db.ping", trace.WithSpanKind(trace.SpanKindClient))
		defer span.End()
	}
	ctx, cancel := p.QueryContext(ctx)
	defer cancel()
	return queryError("ping", database.PingContext(ctx))
}

func (p *Pool) SetTracer(tracer trace.Tracer) {
	p.mu.Lock()
	p.tracer = tracer
	p.mu.Unlock()
}

func (p *Pool) Stats() PoolStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.postgres != nil:
		stats := p.postgres.Stat()
		return PoolStats{Acquired: int(stats.AcquiredConns()), Idle: int(stats.IdleConns())}
	case p.database != nil:
		stats := p.database.Stats()
		return PoolStats{Acquired: stats.InUse, Idle: stats.Idle}
	default:
		return PoolStats{}
	}
}

func (p *Pool) QueryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= p.queryTimeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, p.queryTimeout)
}

func (p *Pool) String() string { return "database pool" }

func (p *Pool) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, p.String())
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
