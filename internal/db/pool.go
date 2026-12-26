// Package db owns application persistence and PostgreSQL coordination.
package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db/connection"
)

// A role named izena commonly has "$user",public as its default search
// path. Keep application tables out of the default schema inherited by Dex.
const schemaName = "izena_app"

const enginePostgres = connection.PostgreSQL

type PoolStats struct{ Acquired, Idle int }

type Pool struct {
	engine connection.Engine
	databaseDriver
	resourceCatalog
	config                       *pgxpool.Config
	startupTimeout, queryTimeout time.Duration

	mu               sync.Mutex
	database         *bun.DB
	postgres         *pgxpool.Pool
	closeStorage     func(context.Context, chan struct{})
	closing          chan struct{}
	tracer           trace.Tracer
	transactions     map[*Transaction]struct{}
	sessions         map[*bun.Conn]struct{}
	mutationWriter   chan struct{}
	activityWriter   chan struct{}
	admissionWriters chan struct{}
}

func NewPool(databaseURL string, cfg config.DatabaseConfig) (*Pool, error) {
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, NewError("configure", ErrInvalidURL, nil)
	}
	p := &Pool{
		engine:         location.Engine,
		mutationWriter: make(chan struct{}, 1),
		startupTimeout: cfg.StartupTimeout, queryTimeout: cfg.QueryTimeout,
		transactions: make(map[*Transaction]struct{}), sessions: make(map[*bun.Conn]struct{}),
	}
	if err := p.configure(location, cfg); err != nil {
		return nil, err
	}
	if cfg.StartupTimeout <= 0 || cfg.QueryTimeout <= 0 {
		return nil, ErrInvalidConfig
	}
	return p, nil
}

func (p *Pool) configurePostgres(location connection.Location, cfg config.DatabaseConfig) error {
	settings, err := pgxpool.ParseConfig(location.PostgresURL.String())
	if err != nil {
		return NewError("configure", ErrInvalidURL, nil)
	}
	if cfg.MaxConns < 1 || cfg.MaxConns > 1<<31-1 || cfg.MinConns < 0 || cfg.MinConns > cfg.MaxConns ||
		cfg.ConnMaxLifetime <= 0 || cfg.ConnMaxIdleTime <= 0 {
		return ErrInvalidConfig
	}
	settings.ConnConfig.RuntimeParams["search_path"] = schemaName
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
	settings.AfterRelease = reusableSession
	// pgx can establish minimum connections outside the startup context.
	limit := min(cfg.StartupTimeout, cfg.QueryTimeout)
	if d := settings.ConnConfig.ConnectTimeout; d <= 0 || d > limit {
		settings.ConnConfig.ConnectTimeout = limit
	}
	settings.MaxConns = int32(cfg.MaxConns) //nolint:gosec // checked above
	settings.MinConns = int32(cfg.MinConns) //nolint:gosec // checked above
	settings.MaxConnLifetime = cfg.ConnMaxLifetime
	settings.MaxConnIdleTime = cfg.ConnMaxIdleTime
	p.config = settings
	p.databaseDriver = postgresDriver{}
	p.activityWriter = make(chan struct{}, min(2, max(1, cfg.MaxConns/2)))
	p.admissionWriters = make(chan struct{}, min(4, max(1, cfg.MaxConns/2)))
	return nil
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
	return p.start(ctx, p)
}

func (postgresDriver) start(ctx context.Context, p *Pool) error {
	pool, err := pgxpool.NewWithConfig(ctx, p.config.Copy())
	if err != nil {
		return NewError("start PostgreSQL", ErrStartup, err)
	}
	database := p.bunDB(stdlib.OpenDBFromPool(pool))
	p.closeStorage = func(context.Context, chan struct{}) {
		_ = database.Close()
		pool.Close()
	}
	for backoff := 50 * time.Millisecond; ; backoff = min(2*backoff, time.Second) {
		if err := database.PingContext(ctx); err == nil {
			p.database, p.postgres = database, pool
			return nil
		}
		if err := wait(ctx, backoff); err != nil {
			// A background dial can still be in progress. Join cleanup in Close.
			p.closing = make(chan struct{})
			go p.closeDatabase(context.WithoutCancel(ctx), p.closing)
			return NewError("start PostgreSQL", ErrStartup, err)
		}
	}
}

func (p *Pool) Close(ctx context.Context) error {
	p.mu.Lock()
	done := p.closing
	if p.database != nil {
		p.database, p.postgres = nil, nil
		done = make(chan struct{})
		p.closing = done
		go p.closeDatabase(context.WithoutCancel(ctx), done)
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

func (p *Pool) closeDatabase(ctx context.Context, done chan struct{}) {
	p.closeStorage(ctx, done)
	p.mu.Lock()
	p.closeStorage = nil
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

// Ping checks connectivity and, on PostgreSQL, write readiness in one round trip.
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
	if p.engine != enginePostgres {
		return queryError("ping", database.PingContext(ctx))
	}
	var writable bool
	err = database.QueryRowContext(ctx, "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'").Scan(&writable)
	if err != nil {
		return queryError("ping", err)
	}
	if !writable {
		return NewError("check writable primary", ErrQuery, nil)
	}
	return nil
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
