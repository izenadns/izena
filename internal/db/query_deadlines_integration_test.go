//go:build integration

package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestReadinessRequiresWritablePostgres(t *testing.T) {
	t.Setenv("PGOPTIONS", "-c default_transaction_read_only=on")
	p := postgresTestPool(t, 2, time.Second)
	if err := p.Ping(t.Context()); !errors.Is(err, ErrQuery) {
		t.Fatalf("read-only PostgreSQL session reported ready: %v", err)
	}
}

func TestQueryDeadlineAndTransactionScope(t *testing.T) {
	ctx := t.Context()
	p := postgresTestPool(t, 2, 250*time.Millisecond)
	test := func(ctx context.Context) {
		t.Helper()
		q, err := p.queries(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		err = q.NewSelect().ColumnExpr("1 from pg_sleep(2)").Scan(ctx, &n)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Bun query timeout: %v", err)
		}
	}
	test(ctx)
	if err := p.execBound(ctx, "select pg_sleep(2)"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bound timeout: %v", err)
	}
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	test(WithTransaction(ctx, tx))
	if err := p.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestPoolQueryCancellationInterruptsLongQuery(t *testing.T) {
	p := postgresTestPool(t, 2, time.Minute)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const query = "select pg_sleep(5) /* cancel active query */"
	queryDone := make(chan error, 1)
	go func() { queryDone <- p.execBound(ctx, query) }()
	check, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	for {
		var sleeping bool
		err := p.SQLDB(t).QueryRowContext(check, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE datname = current_database() AND query = $1 AND wait_event = 'PgSleep')`, query).Scan(&sleeping)
		if err != nil {
			t.Fatal("waiting for active query", err)
		}
		if sleeping {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-queryDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("execBound() error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("execBound() did not stop after caller cancellation")
	}
	if err := p.Ping(t.Context()); err != nil {
		t.Fatal("pool unusable after cancellation", err)
	}
}
