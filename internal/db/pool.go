package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/trace"
)

var (
	ErrInvalidURL    = errors.New("invalid database URL")
	ErrInvalidConfig = errors.New("invalid database settings")
	ErrStartup       = errors.New("database startup failed")
	ErrClosed        = errors.New("database is closed")
	ErrQuery         = errors.New("database query failed")
	ErrInvalidLock   = errors.New("invalid database advisory lock")
)

// Error classifies a database lifecycle failure without including the DSN or
// dependency error text in its public message. Only cancellation and deadline
// causes are exposed through errors.Is; dependency errors remain private.
type Error struct {
	Operation string
	Kind      error
	cause     error
}

// NewError classifies a database failure while keeping its dependency cause private.
func NewError(operation string, kind, cause error) *Error {
	return &Error{Operation: operation, Kind: kind, cause: cause}
}

func (e *Error) Error() string {
	return fmt.Sprintf("database %s: %s", e.Operation, e.Kind)
}

func (e *Error) Unwrap() error {
	return errors.Join(e.Kind, safeCause(e.cause))
}

func safeCause(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// Pool owns the application PostgreSQL pool. It is deliberately the only
// package that knows how the configured pool is created and started.
type Pool struct {
	config         *pgxpool.Config
	startupTimeout time.Duration
	queryTimeout   time.Duration

	mu          sync.RWMutex
	pool        *pgxpool.Pool
	tracer      trace.Tracer
	closingDone chan struct{}

	connectionsMu sync.Mutex
	connections   map[*checkedOutConnection]struct{}
	transactions  map[*Transaction]struct{}
}

// PoolStats is a safe snapshot used by the observability boundary.
type PoolStats struct {
	Acquired int
	Idle     int
}

func NewPool(databaseURL string, databaseConfig config.DatabaseConfig) (*Pool, error) {
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		// pgx's parse error retains the original DSN in an exported field.
		// Do not expose it through errors.As where it could leak credentials.
		return nil, &Error{Operation: "configure", Kind: ErrInvalidURL}
	}

	maxConns, err := boundedInt32(databaseConfig.MaxConns)
	if err != nil || maxConns < 1 {
		return nil, &Error{Operation: "configure", Kind: ErrInvalidConfig, cause: err}
	}
	minConns, err := boundedInt32(databaseConfig.MinConns)
	if err != nil || minConns < 0 || minConns > maxConns {
		return nil, &Error{Operation: "configure", Kind: ErrInvalidConfig, cause: err}
	}
	if databaseConfig.ConnMaxLifetime <= 0 || databaseConfig.ConnMaxIdleTime <= 0 || databaseConfig.StartupTimeout <= 0 || databaseConfig.QueryTimeout <= 0 {
		return nil, &Error{Operation: "configure", Kind: ErrInvalidConfig}
	}

	poolConfig.MaxConns = maxConns
	poolConfig.MinConns = minConns
	poolConfig.MaxConnLifetime = databaseConfig.ConnMaxLifetime
	poolConfig.MaxConnIdleTime = databaseConfig.ConnMaxIdleTime

	return &Pool{
		config:         poolConfig,
		startupTimeout: databaseConfig.StartupTimeout,
		queryTimeout:   databaseConfig.QueryTimeout,
		connections:    make(map[*checkedOutConnection]struct{}),
		transactions:   make(map[*Transaction]struct{}),
	}, nil
}

func boundedInt32(value int) (int32, error) {
	if value < 0 || int64(value) > int64(1<<31-1) {
		return 0, ErrInvalidConfig
	}
	return int32(value), nil //nolint:gosec // the bounds check proves this conversion is safe
}

// Start opens the pool and verifies a connection within the configured
// startup budget. Failed pings are retried with bounded backoff until the
// budget or caller context is exhausted. The application lifecycle calls
// Start and Close sequentially.
func (p *Pool) Start(ctx context.Context) error {
	p.mu.RLock()
	started := p.pool != nil
	p.mu.RUnlock()
	if started {
		return nil
	}
	startupContext, cancel := context.WithTimeout(ctx, p.startupTimeout)
	defer cancel()
	backoff := 50 * time.Millisecond
	for {
		if err := startupContext.Err(); err != nil {
			return &Error{Operation: "start", Kind: ErrStartup, cause: err}
		}
		pool, err := pgxpool.NewWithConfig(startupContext, p.config.Copy())
		if err == nil {
			err = pool.Ping(startupContext)
			if err == nil {
				p.mu.Lock()
				if startupErr := startupContext.Err(); startupErr != nil {
					p.mu.Unlock()
					pool.Close()
					return &Error{Operation: "start", Kind: ErrStartup, cause: startupErr}
				}
				p.pool = pool
				p.mu.Unlock()
				return nil
			}
			pool.Close()
		}
		if err := startupContext.Err(); err != nil {
			return &Error{Operation: "start", Kind: ErrStartup, cause: err}
		}
		timer := time.NewTimer(backoff)
		select {
		case <-startupContext.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return &Error{Operation: "start", Kind: ErrStartup, cause: startupContext.Err()}
		case <-timer.C:
		}
		backoff = min(2*backoff, time.Second)
	}
}

// Close releases the pool. pgxpool.Close waits for checked-out connections and
// has no context-aware variant, so the close runs asynchronously when the
// caller's deadline expires. The pool is detached immediately and rejects new
// acquisitions while any checked-out connection finishes and is closed.
func (p *Pool) Close(ctx context.Context) error {
	p.mu.Lock()
	closingDone := p.closingDone
	if closingDone == nil {
		pool := p.pool
		p.pool = nil
		if pool == nil {
			p.mu.Unlock()
			return nil
		}
		closingDone = make(chan struct{})
		p.closingDone = closingDone
		p.mu.Unlock()

		go func() {
			pool.Close()
			p.mu.Lock()
			p.closingDone = nil
			p.mu.Unlock()
			close(closingDone)
		}()
	} else {
		p.mu.Unlock()
	}
	select {
	case <-closingDone:
		return nil
	case <-ctx.Done():
		p.forceCloseConnections()
		return &Error{Operation: "close", Kind: ErrClosed, cause: ctx.Err()}
	}
}

// checkedOutConnection lets pool shutdown close a session held by a callback.
type checkedOutConnection struct {
	pool     *Pool
	conn     *pgxpool.Conn
	stateMu  sync.Mutex
	released bool
}

func (c *checkedOutConnection) withRaw(fn func(*pgx.Conn) error) error {
	c.stateMu.Lock()
	if c.released {
		c.stateMu.Unlock()
		return &Error{Operation: "migration connection", Kind: ErrClosed}
	}
	raw := c.conn.Conn()
	c.stateMu.Unlock()
	return fn(raw)
}

func (c *checkedOutConnection) release() {
	c.stateMu.Lock()
	if c.released {
		c.stateMu.Unlock()
		return
	}
	c.released = true
	conn := c.conn
	c.stateMu.Unlock()
	c.pool.unregisterConnection(c)
	conn.Release()
}

func (c *checkedOutConnection) forceClose(ctx context.Context) {
	c.stateMu.Lock()
	if c.released {
		c.stateMu.Unlock()
		return
	}
	c.released = true
	conn := c.conn
	c.stateMu.Unlock()
	c.pool.unregisterConnection(c)
	discardPoolConnection(ctx, conn)
}

func (p *Pool) trackConnection(conn *pgxpool.Conn) *checkedOutConnection {
	tracked := &checkedOutConnection{pool: p, conn: conn}
	p.connectionsMu.Lock()
	p.connections[tracked] = struct{}{}
	p.connectionsMu.Unlock()
	return tracked
}

// WithAdvisoryLock executes fn while holding a PostgreSQL advisory lock. When
// ctx carries a transaction owned by this pool, the lock is transaction-scoped
// and remains held until that transaction commits or rolls back. Otherwise the
// callback's queries and transactions use the lock-owning connection. The
// pool discards the connection if release fails and preserves the callback's
// result.
func (p *Pool) WithAdvisoryLock(ctx context.Context, key int64, fn func(context.Context) error) error {
	if fn == nil {
		return &Error{Operation: "advisory lock", Kind: ErrInvalidLock}
	}
	if tx, ok := transactionFromContext(ctx); ok && tx != nil && tx.pool == p {
		if tx.hasSessionAdvisoryLock(key) {
			return fn(ctx)
		}
		if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", key); err != nil {
			return &Error{Operation: "acquire advisory lock", Kind: ErrQuery, cause: err}
		}
		return fn(ctx)
	}
	return p.WithAdvisoryLockConnection(ctx, key, func(raw *pgx.Conn) error {
		return fn(context.WithValue(ctx, advisoryConnectionKey{}, advisoryConnection{pool: p, conn: raw}))
	})
}

// WithAdvisoryLockConnection provides the lock-owning session to database
// infrastructure that must use a raw PostgreSQL connection.
func (p *Pool) WithAdvisoryLockConnection(ctx context.Context, key int64, fn func(*pgx.Conn) error) error {
	if fn == nil {
		return &Error{Operation: "advisory lock", Kind: ErrInvalidLock}
	}
	session, err := p.acquireSessionAdvisoryLockConnection(ctx, key)
	if err != nil {
		return err
	}
	conn := p.trackConnection(session)
	defer func() {
		unlockErr := conn.withRaw(func(raw *pgx.Conn) error {
			return unlockSessionAdvisoryLock(ctx, raw, key)
		})
		if unlockErr != nil {
			conn.forceClose(ctx)
			return
		}
		conn.release()
	}()
	return conn.withRaw(fn)
}

func unlockSessionAdvisoryLock(ctx context.Context, conn *pgx.Conn, key int64) error {
	unlockContext, cancel := requestcontext.Cleanup(ctx, time.Second)
	defer cancel()
	var released bool
	err := conn.QueryRow(unlockContext, "select pg_advisory_unlock($1)", key).Scan(&released)
	if err != nil || !released {
		slog.ErrorContext(ctx, "database advisory lock release failed", "lock_key", key)
		return &Error{Operation: "release advisory lock", Kind: ErrQuery, cause: err}
	}
	return nil
}

// acquireSessionAdvisoryLockConnection waits without pinning a pool
// connection while another process owns the lock. The caller owns the
// returned connection and must either release it or transfer it to a
// transaction.
func (p *Pool) acquireSessionAdvisoryLockConnection(ctx context.Context, key int64) (*pgxpool.Conn, error) {
	backoff := 5 * time.Millisecond
	for {
		pool, err := p.activePool("acquire advisory lock")
		if err != nil {
			return nil, err
		}
		attemptContext, cancel := p.QueryContext(ctx)
		conn, err := pool.Acquire(attemptContext)
		if err != nil {
			cancel()
			return nil, &Error{Operation: "acquire advisory lock", Kind: ErrQuery, cause: err}
		}
		var acquired bool
		err = conn.Conn().QueryRow(attemptContext, "select pg_try_advisory_lock($1)", key).Scan(&acquired)
		cancel()
		if err != nil {
			// The server may have granted the session lock before the result
			// became unreadable (for example, if cancellation races with the
			// response). Discard the connection rather than returning an
			// unknown lock state to the application pool.
			discardPoolConnection(ctx, conn)
			return nil, &Error{Operation: "acquire advisory lock", Kind: ErrQuery, cause: err}
		}
		if acquired {
			return conn, nil
		}
		conn.Release()

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, &Error{Operation: "acquire advisory lock", Kind: ErrQuery, cause: ctx.Err()}
		case <-timer.C:
		}
		if backoff < 100*time.Millisecond {
			backoff *= 2
			if backoff > 100*time.Millisecond {
				backoff = 100 * time.Millisecond
			}
		}
	}
}

func discardPoolConnection(ctx context.Context, conn *pgxpool.Conn) {
	if conn == nil {
		return
	}
	raw := conn.Hijack()
	closeContext, cancel := requestcontext.Cleanup(ctx, time.Second)
	_ = raw.Close(closeContext)
	cancel()
}

func (p *Pool) unregisterConnection(conn *checkedOutConnection) {
	p.connectionsMu.Lock()
	delete(p.connections, conn)
	p.connectionsMu.Unlock()
}

func (p *Pool) unregisterTransaction(transaction *Transaction) {
	p.connectionsMu.Lock()
	delete(p.transactions, transaction)
	p.connectionsMu.Unlock()
}

func (p *Pool) forceCloseConnections() {
	p.connectionsMu.Lock()
	connections := make([]*checkedOutConnection, 0, len(p.connections))
	for conn := range p.connections {
		connections = append(connections, conn)
	}
	transactions := make([]*Transaction, 0, len(p.transactions))
	for transaction := range p.transactions {
		transactions = append(transactions, transaction)
	}
	p.connectionsMu.Unlock()
	for _, conn := range connections {
		conn.forceClose(context.Background())
	}
	for _, transaction := range transactions {
		transaction.forceClose()
	}
}

func (p *Pool) String() string {
	return "database pool"
}

func (p *Pool) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "database pool")
}

func (p *Pool) activePool(operation string) (*pgxpool.Pool, error) {
	p.mu.RLock()
	pool := p.pool
	p.mu.RUnlock()
	if pool == nil {
		return nil, &Error{Operation: operation, Kind: ErrClosed}
	}
	return pool, nil
}

// Ping verifies that the application pool can reach PostgreSQL. It is used by
// readiness checks and never exposes the configured DSN to callers.
func (p *Pool) Ping(ctx context.Context) error {
	pool, err := p.activePool("ping")
	if err != nil {
		return err
	}
	tracer := p.Tracer()
	if tracer != nil {
		spanContext, span := tracer.Start(ctx, "db.ping", trace.WithSpanKind(trace.SpanKindClient))
		defer span.End()
		ctx = spanContext
	}
	if err := pool.Ping(ctx); err != nil {
		return &Error{Operation: "ping", Kind: ErrQuery, cause: err}
	}
	return nil
}

// SetTracer attaches the optional OpenTelemetry tracer used for bounded
// database health spans. The pool remains fully functional when it is nil.
func (p *Pool) SetTracer(tracer trace.Tracer) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.tracer = tracer
	p.mu.Unlock()
}

func (p *Pool) Tracer() trace.Tracer {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tracer
}

// Stats returns a point-in-time pool snapshot. A closed or never-started pool
// reports zeroes, which keeps metrics scraping safe during shutdown.
func (p *Pool) Stats() PoolStats {
	if p == nil {
		return PoolStats{}
	}
	p.mu.RLock()
	pool := p.pool
	p.mu.RUnlock()
	if pool == nil {
		return PoolStats{}
	}
	stats := pool.Stat()
	return PoolStats{Acquired: int(stats.AcquiredConns()), Idle: int(stats.IdleConns())}
}

// QueryContext applies the configured default timeout unless the caller has
// already supplied an earlier deadline. The returned cancel function is always
// safe to call.
func (p *Pool) QueryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		if time.Until(deadline) <= p.queryTimeout {
			return ctx, func() {}
		}
	}
	return context.WithTimeout(ctx, p.queryTimeout)
}
