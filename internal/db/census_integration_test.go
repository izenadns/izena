//go:build integration

package db_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestPublisherLeaseFencesFormerOwner(t *testing.T) {
	ctx := t.Context()
	pool := repository(t)
	a, b := uuid.New(), uuid.New()
	first, err := pool.TakePublisherLease(ctx, a, 0)
	if err != nil || first < 1 {
		t.Fatalf("first lease %d %v", first, err)
	}
	defer func() { _ = pool.ReleasePublisherLease(ctx, a, first) }()
	if epoch, err := pool.TakePublisherLease(ctx, a, first); err != nil || epoch != first {
		t.Fatalf("renewal %d %v", epoch, err)
	}
	if epoch, err := pool.TakePublisherLease(ctx, b, 0); err != nil || epoch != 0 {
		t.Fatalf("competing lease %d %v", epoch, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE census_publisher SET expires_at = 1 WHERE owner = ?", a); err != nil {
		t.Fatal(err)
	}
	second, err := pool.TakePublisherLease(ctx, b, 0)
	if err != nil || second <= first {
		t.Fatalf("handover %d %v", second, err)
	}
	defer func() { _ = pool.ReleasePublisherLease(ctx, b, second) }()
	if epoch, err := pool.TakePublisherLease(ctx, a, first); err != nil || epoch != 0 {
		t.Fatalf("stale renewal %d %v", epoch, err)
	}
	if err := pool.ReleasePublisherLease(ctx, a, first); err != nil {
		t.Fatal(err)
	}
	if epoch, err := pool.TakePublisherLease(ctx, b, second); err != nil || epoch != second {
		t.Fatalf("lost current lease %d %v", epoch, err)
	}
}

func TestCensusScopesDailyAuditCounts(t *testing.T) {
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	ctx := t.Context()
	row := registerForWork(t, pool, "audit-scope", uuid.NewString())
	other := registerForWork(t, pool, "audit-scope", uuid.NewString())
	now, err := pool.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	today := now.Truncate(24 * time.Hour)
	yesterday := today.Add(-5 * time.Minute)
	env, detached, missing := row.EnvironmentID, uuid.New(), uuid.New()
	add := func(environment, server *uuid.UUID, zone *string, action, resource, status string, at time.Time) {
		t.Helper()
		_, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: environment, ServerID: server, ZoneID: zone,
			ActorKind: "system", Action: action, ResourceType: resource, Status: status,
			RequestID: uuid.NewString(), Details: json.RawMessage(`{}`), CreatedAt: at, CompletedAt: &at,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add(&env, nil, nil, "zone.create", "zone", "succeeded", yesterday)
	add(&env, &row.ID, nil, "server.update", "server", "succeeded", today)
	add(&env, &row.ID, new("allowed"), "rrset.replace", "rrset", "succeeded", today)
	add(&env, &row.ID, new("allowed"), "dnssec.update", "dnssec", "failed", today)
	add(&env, &row.ID, new("hidden"), "rrset.replace", "rrset", "succeeded", today)
	add(&env, &detached, new("allowed"), "rrset.replace", "rrset", "succeeded", today)
	add(&env, &row.ID, nil, "server.test", "server", "succeeded", today)
	add(&env, &row.ID, nil, "server.update", "server", "succeeded", today.AddDate(0, 0, -3))
	add(&env, &row.ID, nil, "server.update", "server", "succeeded", today.AddDate(0, 0, 1))
	add(&missing, nil, nil, "environment.update", "environment", "failed", today)
	add(nil, nil, nil, "user.create", "user", "succeeded", today)
	add(&other.EnvironmentID, nil, nil, "zone.create", "zone", "succeeded", yesterday)
	counts, err := pool.CountAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var matched int64
	for _, count := range counts {
		if count.EnvironmentID != nil && *count.EnvironmentID == env && count.Action == "zone.create" && count.Status == "succeeded" {
			matched += count.Count
		}
	}
	if matched != 1 {
		t.Fatalf("audit counts = %+v", counts)
	}

	check := func(environment uuid.UUID, targets db.EnvironmentTargets, want map[string]int64) {
		t.Helper()
		view, err := pool.ReadCensus(ctx, environment, targets, 3)
		if err != nil {
			t.Fatal(err)
		}
		got := make(map[string]int64)
		for _, item := range view.Days {
			got[item.Day+" "+item.ResourceType+" "+item.Status] += item.Count
		}
		if !maps.Equal(got, want) {
			t.Fatalf("scope %v: got %v, want %v", targets, got, want)
		}
	}
	day := today.Format(time.DateOnly)
	check(env, nil, map[string]int64{yesterday.Format(time.DateOnly) + " zone succeeded": 1, day + " server succeeded": 1, day + " rrset succeeded": 3, day + " dnssec failed": 1})
	check(env, db.EnvironmentTargets{row.ID: nil, detached: nil}, map[string]int64{day + " server succeeded": 1, day + " rrset succeeded": 2, day + " dnssec failed": 1})
	check(env, db.EnvironmentTargets{row.ID: {"allowed": true}, other.ID: {"hidden": true}}, map[string]int64{day + " rrset succeeded": 1, day + " dnssec failed": 1})
	check(env, db.EnvironmentTargets{detached: nil}, nil)
	check(env, db.EnvironmentTargets{}, nil)
	check(missing, nil, nil)
}

func TestScopedAuditQueriesScalePastSQLiteExpressionDepthLimit(t *testing.T) {
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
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
