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
	pool := dbtest.OpenWithParents(t, db.TestDatabaseURL(t), 4)
	ctx := t.Context()
	now, err := pool.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	today := now.UTC().Truncate(24 * time.Hour)
	yesterday := today.Add(-time.Minute)
	env, other, missing := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{env, other} {
		if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: id.String(), CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = pool.DeleteEnvironment(ctx, id) }()
	}
	parent := db.ParentRef{Kind: "fixture.parent", ID: uuid.New()}
	detached := db.ParentRef{Kind: "fixture.detached", ID: parent.ID}
	alternate := db.ParentRef{Kind: "fixture.other", ID: parent.ID}
	for ref, id := range map[db.ParentRef]uuid.UUID{parent: env, alternate: other} {
		if err := pool.RegisterTestParent(ctx, ref, id, "example"); err != nil {
			t.Fatal(err)
		}
	}
	add := func(id *uuid.UUID, ref *db.ParentRef, item *string, action, resource, status string, at time.Time) {
		t.Helper()
		_, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: id, Parent: ref, ItemID: item, ActorKind: "system", Action: action, ResourceType: resource, Status: status,
			RequestID: uuid.NewString(), Details: json.RawMessage(`{}`), CreatedAt: at, CompletedAt: &at,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add(&env, nil, nil, "environment.create", "environment", "succeeded", yesterday)
	add(&env, &parent, nil, "parent.update", "parent", "succeeded", today)
	add(&env, &parent, new("allowed"), "item.update", "item", "succeeded", today)
	add(&env, &parent, new("allowed"), "access.grant.create", "grant", "failed", today)
	add(&env, &parent, new("allowed"), "access.grant.create", "grant", "failed", today)
	add(&env, &parent, new("hidden"), "item.update", "item", "succeeded", today)
	add(&env, &detached, new("allowed"), "item.update", "item", "succeeded", today)
	add(&env, &parent, nil, "parent.update", "parent", "failed", today.AddDate(0, 0, -3))
	add(&env, &parent, nil, "parent.update", "parent", "failed", today.AddDate(0, 0, 1))
	add(&missing, nil, nil, "environment.update", "environment", "failed", today)
	add(nil, nil, nil, "user.create", "user", "succeeded", today)
	add(&other, nil, nil, "environment.create", "environment", "succeeded", yesterday)
	counts, err := pool.CountAuditEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var matched int64
	for _, count := range counts {
		if count.EnvironmentID != nil && *count.EnvironmentID == env && count.Action == "environment.create" && count.Status == "succeeded" {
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
		if view.Now.IsZero() {
			t.Fatal("missing database time in census snapshot")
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
	check(env, nil, map[string]int64{yesterday.Format(time.DateOnly) + " environment succeeded": 1, day + " parent succeeded": 1, day + " item succeeded": 3, day + " grant failed": 2})
	check(env, db.EnvironmentTargets{parent: nil, detached: nil}, map[string]int64{day + " parent succeeded": 1, day + " item succeeded": 2, day + " grant failed": 2})
	check(env, db.EnvironmentTargets{parent: {"allowed": true}, alternate: {"hidden": true}}, map[string]int64{day + " item succeeded": 1, day + " grant failed": 2})
	check(env, db.EnvironmentTargets{detached: nil}, nil)
	check(env, db.EnvironmentTargets{}, nil)
	check(missing, nil, nil)
}

func TestScopedAuditQueriesHandleLargeSelections(t *testing.T) {
	pool := dbtest.OpenWithParents(t, db.TestDatabaseURL(t), 4)
	ctx := t.Context()
	envID, actorID := uuid.New(), uuid.New()
	parent := db.ParentRef{Kind: "fixture.parent", ID: uuid.New()}
	if err := pool.RegisterTestParent(ctx, parent, envID, "example"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	targetItem := "item-1199"
	if _, err := pool.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: uuid.New(), EnvironmentID: &envID, Parent: &parent, ItemID: &targetItem,
		ActorKind: "user", ActorID: &actorID, Action: "item.update", ResourceType: "item",
		Status: "succeeded", RequestID: uuid.NewString(), Details: json.RawMessage(`{"actor_name":"Alice"}`),
		CreatedAt: now, CompletedAt: &now,
	}); err != nil {
		t.Fatal(err)
	}

	// Exercise both a large single-parent grant and a wide set of concrete
	// parent/item pairs without building a nested expression per target.
	same := db.EnvironmentTargets{parent: {}}
	many := db.EnvironmentTargets{parent: {targetItem: true}}
	for i := range 1200 {
		item := fmt.Sprintf("item-%d", i)
		same[parent][item] = true
		many[db.ParentRef{Kind: parent.Kind, ID: uuid.New()}] = map[string]bool{item: true}
	}
	for _, targets := range []db.EnvironmentTargets{same, many} {
		events, err := pool.ListAuditEvents(ctx, db.AuditEventFilter{EnvironmentID: &envID, Scope: targets, Limit: 10})
		if err != nil || len(events) != 1 {
			t.Fatalf("list across %d parents: got %d events, want 1, err = %v", len(targets), len(events), err)
		}
	}
	choices, err := pool.ListAuditFilterChoices(ctx, db.AuditFilterChoiceFilter{
		Filter:    db.AuditEventFilter{EnvironmentID: &envID, Scope: many},
		Dimension: "actor",
		Limit:     10,
	})
	if err != nil || len(choices) != 1 || choices[0].Name != "Alice" {
		t.Fatalf("multi-parent 1,200-item ListAuditFilterChoices() = %+v, err = %v; want [Alice]", choices, err)
	}
}
