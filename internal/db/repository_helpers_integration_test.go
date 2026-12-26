//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
)

func repository(t *testing.T) *db.Pool {
	t.Helper()
	return dbtest.Open(t, db.TestDatabaseURL(t), 4)
}

// PostgreSQL replicas use independent pools. SQLite has one directory owner.
func replicaPools(t *testing.T) (*db.Pool, *db.Pool) {
	t.Helper()
	url, engine := db.TestDatabase(t)
	first := dbtest.Open(t, url, 4)
	if engine == connection.PostgreSQL {
		return first, dbtest.Open(t, url, 4)
	}
	return first, first
}

// Wait for the competing PostgreSQL transaction to reach the held lock.
func waitForBlockedPeer(ctx context.Context, tx *db.Transaction) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	const blocked = "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))"
	for {
		var waiting bool
		if err := tx.QueryRow(ctx, blocked).Scan(&waiting); err != nil || waiting {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func registerForWork(t *testing.T, pool *db.Pool, provider, target string) db.ServerRecord {
	t.Helper()
	now := time.Now().UTC()
	env, err := pool.CreateEnvironment(t.Context(), db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.WithoutCancel(t.Context()), env.ID) })
	row, err := pool.CreateServer(t.Context(), db.ServerRecord{ID: uuid.New(), EnvironmentID: env.ID, ProviderID: provider, TargetKey: target, Name: "main", CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(t.Context()), env.ID, row.ID) })
	return row
}

func inventoryReport(a db.ServerAttempt) db.ServerReport {
	return db.ServerReport{
		ServerID: a.ServerID, JobID: a.JobID, Revision: a.Revision,
		ObservedAt: a.StartedAt, CompletedAt: a.StartedAt, Version: 1, Nonce: []byte{1}, Ciphertext: []byte{2},
	}
}
