//go:build integration

package db_test

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

func TestDailyActivityExcludesServerProbes(t *testing.T) {
	pool := repository(t)
	ctx := t.Context()
	row := registerForWork(t, pool, "audit-scope", uuid.NewString())
	now := time.Now().UTC()
	for _, action := range []string{"server.test", "server.update"} {
		if _, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: &row.EnvironmentID, Parent: new(db.ServerParent(row.ID)), ActorKind: "system", Action: action, ResourceType: "server", Status: "succeeded",
			RequestID: uuid.NewString(), Details: []byte(`{}`), CreatedAt: now, CompletedAt: &now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	view, err := pool.ReadCensus(ctx, row.EnvironmentID, db.EnvironmentTargets{db.ServerParent(row.ID): nil}, 3)
	if err != nil || len(view.Days) != 1 || view.Days[0].Count != 1 {
		t.Fatalf("daily activity = %+v, %v", view.Days, err)
	}
}
