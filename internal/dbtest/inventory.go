//go:build integration

package dbtest

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

// ClaimInventory starts a real inventory attempt with one due registration.
func ClaimInventory(t *testing.T, p *db.Pool, row db.ServerRecord, job int64) db.ServerAttempt {
	t.Helper()
	ctx := t.Context()
	if err := p.ReserveServerWork(ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) { return job, nil }); err != nil {
		t.Fatal(err)
	}
	a, ok, err := p.ClaimServerWork(ctx, row.ID, db.InventoryWork, job)
	if err != nil || !ok {
		t.Fatalf("claim inventory job %d: claimed=%t, err=%v", job, ok, err)
	}
	a.ConfiguredAt = row.ConfigurationUpdatedAt
	return a
}
