//go:build integration

package db

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
)

func postgresTestPool(t *testing.T, size int, timeout time.Duration) *Pool {
	t.Helper()
	pool, err := NewPool(PostgreSQLTestURL(t), config.DatabaseConfig{
		MaxConns: size, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 10 * time.Second, QueryTimeout: timeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Errorf("close integration pool: %v", err)
		}
	})
	return pool
}

func (p *Pool) SQLDB(t *testing.T) *sql.DB {
	t.Helper()
	database, err := p.connection()
	if err != nil {
		t.Fatal(err)
	}
	return database.DB
}

func (p *Pool) Exec(ctx context.Context, statement string, args ...any) (int64, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	result, err := dbConn.NewRaw(statement, args...).Exec(ctx)
	if err != nil {
		return 0, queryError("query", err)
	}
	return result.RowsAffected()
}

func (tx *Transaction) Exec(ctx context.Context, statement string, args ...any) (int64, error) {
	return tx.pool.Exec(WithTransaction(ctx, tx), statement, args...)
}

type scanRow func(...any) error

func (r scanRow) Scan(dest ...any) error { return r(dest...) }

func (p *Pool) QueryRow(ctx context.Context, statement string, args ...any) scanRow {
	return func(dest ...any) error {
		dbConn, err := p.queries(ctx)
		if err != nil {
			return err
		}
		return queryError("query", dbConn.NewRaw(statement, args...).Scan(ctx, dest...))
	}
}

func (tx *Transaction) QueryRow(ctx context.Context, statement string, args ...any) scanRow {
	return tx.pool.QueryRow(WithTransaction(ctx, tx), statement, args...)
}

func (p *Pool) UseFixedTestParents(table, kind string) {
	p.resources = resourceSource{table: table, kind: kind}
}
