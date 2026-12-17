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

func TestCensusScopesDailyAuditCounts(t *testing.T) {
	pool := startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
	ctx := context.WithoutCancel(t.Context())
	first, second := uuid.New(), uuid.New()
	createdAt := time.Now().UTC()
	for _, id := range []uuid.UUID{first, second} {
		if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: id.String(), CreatedAt: createdAt, UpdatedAt: createdAt}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteEnvironment(context.Background(), id) })
	}
	now, err := pool.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	today := now.UTC().Truncate(24 * time.Hour)
	baseDay, nextDay := today.Add(-5*time.Minute), today.Add(5*time.Minute)
	preWindow := today.Add(-72 * time.Hour)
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
		// Connection health tests (server.test) must be excluded from the daily census.
		{
			ID: uuid.New(), EnvironmentID: &first, ServerID: &scopedServerID,
			ActorKind: "user", ActorID: &scopedActorID, Action: "server.test", ResourceType: "server",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
		// Pre-window (< since) events must be excluded from the daily census.
		{
			ID: uuid.New(), EnvironmentID: &first, ActorKind: "system", Action: "zone.delete", ResourceType: "zone",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: preWindow, CompletedAt: &preWindow,
		},
		// Global (nil environment) events must be excluded from the daily census.
		{
			ID: uuid.New(), EnvironmentID: nil, ActorKind: "system", Action: "user.create", ResourceType: "user",
			Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
		// Unverified/deleted environment IDs must be excluded from the daily census.
		{
			ID: uuid.New(), EnvironmentID: &nonExistentEnv, ActorKind: "user", ActorID: &scopedActorID, Action: "environment.update", ResourceType: "environment",
			Status: "failed", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`),
			CreatedAt: nextDay, CompletedAt: &nextDay,
		},
	}
	other := seedEvents[0]
	other.ID, other.EnvironmentID, other.RequestID = uuid.New(), &second, uuid.NewString()
	for _, ev := range append(seedEvents, other) {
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

	if missing, err := pool.ReadCensus(ctx, nonExistentEnv, nil, 3); err != nil || len(missing.Days) != 0 {
		t.Fatalf("deleted environment returned %d days: %v", len(missing.Days), err)
	}
	view, err := pool.ReadCensus(ctx, first, nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	byDay := map[string]int64{}
	var scoped int64
	for _, item := range view.Days {
		if item.EnvironmentID == nil || *item.EnvironmentID != first {
			t.Fatalf("unexpected environment: %+v", item)
		}
		byDay[item.Day] += item.Count
		if item.ServerID != nil && *item.ServerID == scopedServerID && item.ZoneID != nil && *item.ZoneID == scopedZoneID {
			scoped += item.Count
		}
	}
	if len(byDay) != 2 || byDay[baseDay.Format(time.DateOnly)] != 1 || byDay[nextDay.Format(time.DateOnly)] != 1 || scoped != 1 {
		t.Fatalf("daily counts %v, scoped %d, want one event each on %s and %s and one scoped", byDay, scoped, baseDay, nextDay)
	}
}

func TestScopedAuditQueriesScalePastSQLiteExpressionDepthLimit(t *testing.T) {
	pool := startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
	ctx := t.Context()
	row := registerForWork(t, pool, "audit-scale", uuid.NewString())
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
