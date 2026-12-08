//go:build integration

package db_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestCensusReadsEnvironmentBatchesAndAuditCounts(t *testing.T) {
	pool := startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
	ctx := context.WithoutCancel(t.Context())
	first, second := uuid.New(), uuid.New()
	if first.String() > second.String() {
		first, second = second, first
	}
	createdAt := time.Now().UTC()
	for _, id := range []uuid.UUID{first, second} {
		if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: id.String(), CreatedAt: createdAt, UpdatedAt: createdAt}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteEnvironment(context.Background(), id) })
	}
	ordered := make([]uuid.UUID, 0, 2)
	after := uuid.Nil
	for {
		page, err := pool.ListEnvironmentBatch(ctx, after, 128)
		if err != nil {
			t.Fatal(err)
		}
		for _, environment := range page {
			if environment.ID == first || environment.ID == second {
				ordered = append(ordered, environment.ID)
			}
		}
		if len(page) < 128 {
			break
		}
		after = page[len(page)-1].ID
	}
	if len(ordered) != 2 {
		t.Fatalf("environments = %v", ordered)
	}
	found := false
	after = ordered[0]
	for !found {
		page, err := pool.ListEnvironmentBatch(ctx, after, 128)
		if err != nil {
			t.Fatal(err)
		}
		for _, environment := range page {
			if environment.ID == ordered[0] {
				t.Fatal("batch included the cursor environment")
			}
			if environment.ID == ordered[1] {
				found = true
			}
		}
		if found || len(page) < 128 {
			break
		}
		after = page[len(page)-1].ID
	}
	if !found {
		t.Fatal("batch missed the later environment")
	}
	if _, err := pool.ListEnvironmentBatch(ctx, uuid.Nil, 0); err == nil {
		t.Fatal("invalid batch limit was accepted")
	}

	baseDay := time.Date(2026, time.December, 7, 23, 55, 0, 0, time.UTC)
	nextDay := time.Date(2026, time.December, 8, 0, 5, 0, 0, time.UTC)
	preWindow := time.Date(2026, time.December, 6, 23, 59, 0, 0, time.UTC)
	since := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
	nonExistentEnv := uuid.New()
	scopedServerID, scopedActorID := uuid.New(), uuid.New()
	scopedZoneID := "scoped.example."

	seedEvents := []db.AuditEventRecord{
		{
			ID: uuid.New(), EnvironmentID: &first, ActorKind: "system", Action: "zone.create", ResourceType: "zone",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: baseDay, CompletedAt: &baseDay,
		},
		{
			ID: uuid.New(), EnvironmentID: &first, ServerID: &scopedServerID, ZoneID: &scopedZoneID,
			ActorKind: "user", ActorID: &scopedActorID, Action: "rrset.replace", ResourceType: "rrset",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
		// Connection health tests (server.test) must be excluded from CountDailyAuditEvents.
		{
			ID: uuid.New(), EnvironmentID: &first, ServerID: &scopedServerID,
			ActorKind: "user", ActorID: &scopedActorID, Action: "server.test", ResourceType: "server",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
		// Pre-window (< since) events must be excluded from CountDailyAuditEvents.
		{
			ID: uuid.New(), EnvironmentID: &first, ActorKind: "system", Action: "zone.delete", ResourceType: "zone",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: preWindow, CompletedAt: &preWindow,
		},
		// Global (nil environment) events must be excluded from CountDailyAuditEvents.
		{
			ID: uuid.New(), EnvironmentID: nil, ActorKind: "system", Action: "user.create", ResourceType: "user",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
		// Unverified/deleted environment IDs must be excluded from CountDailyAuditEvents.
		{
			ID: uuid.New(), EnvironmentID: &nonExistentEnv, ActorKind: "user", ActorID: &scopedActorID, Action: "environment.update", ResourceType: "environment",
			Status: "failed", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
	}
	for _, ev := range seedEvents {
		if _, err := pool.CreateAuditEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	counts, err := pool.CountAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var matched int64
	for _, count := range counts {
		if count.EnvironmentID != nil && *count.EnvironmentID == first && count.Action == "zone.create" && count.Status == "succeeded" {
			matched += count.Count
		}
	}
	if matched != 1 {
		t.Fatalf("audit counts = %+v", counts)
	}

	dailyCounts, err := pool.CountDailyAuditEvents(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	var dec7Total, dec8Total, scopedMatched int64
	for _, item := range dailyCounts {
		if item.EnvironmentID != nil && *item.EnvironmentID == nonExistentEnv {
			t.Fatalf("CountDailyAuditEvents included non-live environment row: %+v", item)
		}
		if item.EnvironmentID == nil {
			t.Fatalf("CountDailyAuditEvents included nil environment row: %+v", item)
		}
		if *item.EnvironmentID == first {
			switch item.Day {
			case "2026-12-07":
				dec7Total += item.Count
			case "2026-12-08":
				dec8Total += item.Count
				if item.ServerID != nil && *item.ServerID == scopedServerID && item.ZoneID != nil && *item.ZoneID == scopedZoneID {
					scopedMatched += item.Count
				}
			default:
				t.Fatalf("CountDailyAuditEvents returned out-of-window day %q: %+v", item.Day, item)
			}
		}
	}
	if dec7Total != 1 || dec8Total != 1 || scopedMatched != 1 {
		t.Fatalf("daily audit counts = %+v, want 1 on 2026-12-07, 1 on 2026-12-08 (excluding server.test), and 1 scoped", dailyCounts)
	}
}

func TestScopedAuditQueriesScalePastSQLiteExpressionDepthLimit(t *testing.T) {
	pool := startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
	ctx := t.Context()
	created := time.Now().UTC()
	env, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: created, UpdatedAt: created})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.WithoutCancel(ctx), env.ID) })
	row, err := pool.CreateServer(ctx, db.ServerRecord{ID: uuid.New(), EnvironmentID: env.ID, Name: "audit", ProviderID: "audit-scale", TargetKey: uuid.NewString(), CreatedAt: created, UpdatedAt: created, ConfigurationUpdatedAt: created})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(ctx), env.ID, row.ID) })
	envID, targetServerID, actorID := row.EnvironmentID, row.ID, uuid.New()
	now := time.Now().UTC()
	targetZone := "zone-1199.example."
	if _, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: uuid.New(), EnvironmentID: &envID, ServerID: &targetServerID, ZoneID: &targetZone,
		ActorKind: "user", ActorID: &actorID, Action: "rrset.replace", ResourceType: "rrset",
		Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{"actor_name":"Alice"}`),
		CreatedAt: now, CompletedAt: &now,
	}); err != nil {
		t.Fatal(err)
	}

	// Cover both large single-server grants and a wide set of concrete
	// server/zone pairs past SQLite's expression-depth limit.
	same := db.EnvironmentTargets{targetServerID: {}}
	many := db.EnvironmentTargets{targetServerID: {targetZone: true}}
	for i := range 1200 {
		zone := fmt.Sprintf("zone-%d.example.", i)
		same[targetServerID][zone] = true
		many[uuid.New()] = map[string]bool{zone: true}
	}
	for _, targets := range []db.EnvironmentTargets{same, many} {
		events, err := pool.ListAuditEvents(ctx, db.AuditEventFilter{EnvironmentID: &envID, Scope: targets, Limit: 10})
		if err != nil || len(events) != 1 {
			t.Fatalf("list across %d servers: got %d events, want 1, err = %v", len(targets), len(events), err)
		}
	}
	choices, err := pool.ListAuditFilterChoices(ctx, db.AuditFilterChoiceFilter{
		Filter:    db.AuditEventFilter{EnvironmentID: &envID, Scope: many},
		Dimension: "actor",
		Limit:     10,
	})
	if err != nil || len(choices) != 1 || choices[0].Name != "Alice" {
		t.Fatalf("multi-server 1,200-zone ListAuditFilterChoices() = %+v, err = %v; want [Alice]", choices, err)
	}
}
