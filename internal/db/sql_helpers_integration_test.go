//go:build integration

package db

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/izenadns/izena/internal/db/connection"
)

func integrationDatabaseURL(t *testing.T) string {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	if location.Engine != connection.PostgreSQL {
		t.Skip("requires PostgreSQL")
	}
	return databaseURL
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
