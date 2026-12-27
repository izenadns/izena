package authz

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/openfga/openfga/assets"
	"github.com/openfga/openfga/pkg/storage/postgres"
	"github.com/openfga/openfga/pkg/storage/sqlcommon"
	"github.com/pressly/goose/v3"
)

const openFGASchema = "openfga"

// OpenFGA returns the same storage error before and during COMMIT. pgx traces
// the command synchronously while its result is still available.
type commitOutcome uint8

const (
	commitFailed commitOutcome = iota
	commitSucceeded
	commitUnconfirmed
)

type tupleWriteKey struct{}
type commitKey struct{}
type commitTracer struct{}

func (commitTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(query.SQL, "commit") {
		if outcome, ok := ctx.Value(tupleWriteKey{}).(*commitOutcome); ok {
			return context.WithValue(ctx, commitKey{}, outcome)
		}
	}
	return ctx
}

func (commitTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, result pgx.TraceQueryEndData) {
	if result.Err == nil {
		return
	}
	if outcome, ok := ctx.Value(commitKey{}).(*commitOutcome); ok {
		*outcome = classifyCommitError(result.CommandTag.String(), result.Err)
	}
}

func classifyCommitError(tag string, err error) commitOutcome {
	// CommandComplete can arrive before the connection fails waiting for ReadyForQuery.
	switch tag {
	case "COMMIT":
		return commitSucceeded
	case "ROLLBACK":
		return commitFailed
	}
	if pgconn.SafeToRetry(err) {
		return commitFailed
	}
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
		// 25P03 terminates an idle transaction. Other disconnects and
		// statement completion unknown (40003) do not establish rollback.
		if pgErr.Code == "25P03" || (pgErr.SeverityUnlocalized == "ERROR" &&
			!strings.HasPrefix(pgErr.Code, "08") && pgErr.Code != "40003") {
			return commitFailed
		}
	}
	return commitUnconfirmed
}

type decisionWatcher struct {
	pgconn.DeadlineContextWatcherHandler
}

func (w *decisionWatcher) HandleCancel(ctx context.Context) {
	// Let a redundant read finish a short round trip instead of closing
	// its socket. Writes and caller cancellations retain pgx's default.
	w.DeadlineDelay = 0
	if caller, ok := ctx.Value(decisionCallerKey{}).(context.Context); ok && caller.Err() == nil && errors.Is(ctx.Err(), context.Canceled) {
		w.DeadlineDelay = 5 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			w.DeadlineDelay = min(w.DeadlineDelay, time.Until(deadline))
		}
	}
	w.DeadlineContextWatcherHandler.HandleCancel(ctx)
}

// openPostgresStorage runs schema setup under the caller's startup lock.
func (r *Runtime) openPostgresStorage(ctx context.Context) (*RelationshipAdapter, error) {
	schemaURL := databaseURLWithSchema(*r.location.PostgresURL)
	startupTimeout := r.startupTimeout
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	database, err := sql.Open("pgx", schemaURL)
	if err != nil {
		return nil, ErrMigration
	}
	if _, err = database.ExecContext(ctx, "create schema if not exists "+openFGASchema); err == nil {
		err = applyMigrations(ctx, database, goose.DialectPostgres, assets.PostgresMigrationDir)
	}
	if closeErr := database.Close(); err != nil || closeErr != nil {
		return nil, ErrMigration
	}

	config, err := pgxpool.ParseConfig(schemaURL)
	if err != nil {
		return nil, ErrUnavailable
	}
	datastore, err := openDatastore(ctx, config, startupTimeout)
	if err != nil {
		return nil, err
	}
	return newStorage(datastore)
}

func openDatastore(ctx context.Context, config *pgxpool.Config, timeout time.Duration) (*postgres.Datastore, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The default pgx pool grows with host CPU count on every replica.
	config.MaxConns = 8
	config.PingTimeout = min(5*time.Second, timeout)
	if config.ConnConfig.ConnectTimeout <= 0 || config.ConnConfig.ConnectTimeout > config.PingTimeout {
		config.ConnConfig.ConnectTimeout = config.PingTimeout
	}
	config.ConnConfig.BuildContextWatcherHandler = func(conn *pgconn.PgConn) ctxwatch.Handler {
		return &decisionWatcher{pgconn.DeadlineContextWatcherHandler{Conn: conn.Conn()}}
	}
	config.ConnConfig.Tracer = commitTracer{}
	// OpenFGA 1.23 explicitly pings with context.Background. PingTimeout
	// only covers checkout. Until handoff its serial retry loop is the sole
	// borrower, so cancellation can safely interrupt the current socket.
	startup := ctx
	var stopPing func() bool
	config.PrepareConn = func(_ context.Context, conn *pgx.Conn) (bool, error) {
		if startup != nil {
			if stopPing != nil {
				stopPing()
			}
			socket := conn.PgConn().Conn()
			stopPing = context.AfterFunc(startup, func() { _ = socket.Close() })
		}
		return true, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, ErrUnavailable
	}
	// Only the read-only constructor can outlive the caller while native
	// backoff unwinds. Stop both hooks before publishing the pool.
	stopClose := context.AfterFunc(ctx, pool.Close)
	ready := make(chan *postgres.Datastore, 1)
	go func() {
		store, err := postgres.NewWithDB(pool, nil, sqlcommon.NewConfig(
			sqlcommon.WithMaxTuplesPerWrite(maxEmbeddedRequestItems),
			sqlcommon.WithPingRetryMaxElapsedTime(timeout),
		))
		if stopPing != nil {
			stopPing()
			stopPing = nil
		}
		startup = nil
		if err != nil {
			close(ready)
			return
		}
		ready <- store
	}()
	select {
	case store := <-ready:
		if store != nil && ctx.Err() == nil && stopClose() {
			return store, nil
		}
	case <-ctx.Done():
	}
	return nil, ErrUnavailable
}

func databaseURLWithSchema(databaseURL url.URL) string {
	if databaseURL.RawQuery != "" && !strings.HasSuffix(databaseURL.RawQuery, "&") {
		databaseURL.RawQuery += "&"
	}
	// pgx uses the last occurrence and preserves literal plus signs in connection options.
	databaseURL.RawQuery += "search_path=" + openFGASchema
	return databaseURL.String()
}
