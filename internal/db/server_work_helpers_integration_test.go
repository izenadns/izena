//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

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
