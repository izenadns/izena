//go:build integration

package db_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestAuditEventsFinalizeAndPreserveHistoricalData(t *testing.T) {
	ctx := t.Context()
	p := dbtest.OpenWithParents(t, db.TestDatabaseURL(t), 4)
	sqlDB := p.SQLDB(t)
	eventID, actorID := uuid.New(), uuid.New()
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := sqlDB.ExecContext(cleanup, "delete from audit_events where actor_id = $1", actorID); err != nil {
			t.Error(err)
		}
	})
	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := p.BeginLocked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	txCtx := db.WithTransaction(ctx, tx)
	group := db.GroupRecord{ID: uuid.New(), Name: "Original name", CreatedAt: createdAt, UpdatedAt: createdAt}
	groupID := group.ID.String()
	if _, err := p.CreateGroup(txCtx, group); err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateAuditEvent(txCtx, db.AuditEventRecord{
		ID: eventID, ActorKind: "user", ActorID: &actorID, Action: "identity.group.create", ResourceType: "group",
		Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{"group_name":"Original name","outcome":"pending"}`), CreatedAt: createdAt,
	}); err != nil {
		t.Fatalf("CreateAuditEvent() error = %v", err)
	}
	transactionEvent, err := p.FinalizeAuditEvent(txCtx, eventID, db.AuditEventFinalization{
		Status: "succeeded", ResourceID: &groupID, Details: json.RawMessage(`{"outcome":"ok"}`), CompletedAt: createdAt.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("FinalizeAuditEvent() error = %v", err)
	}
	if transactionEvent.ResourceID == nil || *transactionEvent.ResourceID != groupID {
		t.Fatal("finalization lost the created group identifier")
	}
	var transactionDetails map[string]string
	if err := json.Unmarshal(transactionEvent.Details, &transactionDetails); err != nil {
		t.Fatal(err)
	}
	if transactionDetails["group_name"] != "Original name" || transactionDetails["outcome"] != "ok" {
		t.Fatalf("finalized details = %#v, want historical name and terminal outcome", transactionDetails)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GroupByID(ctx, group.ID); !errors.Is(err, db.ErrGroupNotFound) {
		t.Fatalf("rolled-back group lookup: %v", err)
	}
	var rollbackEventCount int
	if err := sqlDB.QueryRowContext(ctx, "select count(*) from audit_events where id = $1", eventID).Scan(&rollbackEventCount); err != nil {
		t.Fatalf("audit rollback count: %v", err)
	}
	if rollbackEventCount != 0 {
		t.Fatalf("rolled-back audit event count = %d, want 0", rollbackEventCount)
	}

	largeEventID := uuid.New()
	wantDetails := map[string]string{"group_name": "Original name", "outcome": "pending"}
	terminalDetails := make(map[string]string)
	for index := range 20 {
		wantDetails[fmt.Sprintf("start_%02d", index)] = strings.Repeat("a", 2000)
		terminalDetails[fmt.Sprintf("end_%02d", index)] = strings.Repeat("b", 2000)
	}
	startedJSON, err := json.Marshal(wantDetails)
	if err != nil {
		t.Fatal(err)
	}
	terminalJSON, err := json.Marshal(terminalDetails)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: largeEventID, ActorKind: "user", ActorID: &actorID, Action: "identity.group.update", ResourceType: "group", ResourceID: &groupID,
		Status: "started", RequestID: uuid.NewString(), Details: startedJSON, CreatedAt: createdAt,
	}); err != nil {
		t.Fatalf("CreateAuditEvent(large details) error = %v", err)
	}
	if _, err := p.FinalizeAuditEvent(ctx, largeEventID, db.AuditEventFinalization{
		Status: "succeeded", Details: terminalJSON, CompletedAt: createdAt.Add(time.Second),
	}); err == nil {
		t.Fatal("FinalizeAuditEvent() accepted merged details above 64 KiB")
	}
	var unchangedStatus string
	var unchangedDetails []byte
	if err := sqlDB.QueryRowContext(ctx, "select status, details from audit_events where id = $1", largeEventID).Scan(&unchangedStatus, &unchangedDetails); err != nil {
		t.Fatal(err)
	}
	var storedDetails map[string]string
	if err := json.Unmarshal(unchangedDetails, &storedDetails); err != nil {
		t.Fatal(err)
	}
	if unchangedStatus != "started" || !maps.Equal(storedDetails, wantDetails) {
		t.Fatal("rejected finalization changed the started event")
	}
	finalized, err := p.FinalizeAuditEvent(ctx, largeEventID, db.AuditEventFinalization{
		Status: "succeeded", ResourceID: new(uuid.NewString()), Details: json.RawMessage(`{"outcome":"ok"}`), CompletedAt: createdAt.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("FinalizeAuditEvent(within aggregate bound) error = %v", err)
	}
	if _, err := p.FinalizeAuditEvent(ctx, largeEventID, db.AuditEventFinalization{
		Status: "failed", Details: json.RawMessage(`{"outcome":"again"}`), CompletedAt: createdAt.Add(2 * time.Second),
	}); !errors.Is(err, db.ErrAuditEventNotFound) {
		t.Fatalf("FinalizeAuditEvent(terminal event) error = %v, want not found", err)
	}
	finalizedRows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{ActorID: &actorID, Limit: 1})
	if err != nil {
		t.Fatalf("ListAuditEvents(terminal event) error = %v", err)
	}
	if len(finalizedRows) != 1 || !reflect.DeepEqual(finalizedRows[0], finalized) {
		t.Fatal("repeated finalization changed the committed terminal event")
	}
	if finalizedRows[0].ResourceID == nil || *finalizedRows[0].ResourceID != groupID {
		t.Fatal("completion replaced a known group identifier")
	}
	var committedDetails map[string]string
	if err := json.Unmarshal(finalizedRows[0].Details, &committedDetails); err != nil {
		t.Fatal(err)
	}
	wantDetails["outcome"] = "ok"
	if !maps.Equal(committedDetails, wantDetails) {
		t.Fatal("committed details lost historical values or the terminal outcome")
	}

	t.Run("source deletion preserves the complete historical event", func(t *testing.T) {
		environmentID, parent := uuid.New(), db.ParentRef{Kind: "fixture", ID: uuid.New()}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = p.DetachTestParent(cleanup, parent)
			_ = p.DeleteEnvironment(cleanup, environmentID)
			_ = p.DeleteUser(cleanup, actorID)
		})
		environment, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Historical environment", CreatedAt: createdAt, UpdatedAt: createdAt})
		if err != nil {
			t.Fatalf("CreateEnvironment(history) error = %v", err)
		}
		const parentName = "Historical parent"
		if err := p.RegisterTestParent(ctx, parent, environmentID, parentName); err != nil {
			t.Fatal(err)
		}
		actor, err := p.CreateUser(ctx, db.UserRecord{
			ID: actorID, Email: actorID.String() + "@example.test", NormalizedEmail: actorID.String() + "@example.test",
			DisplayName: "Historical actor", Status: "active", IdentityProvider: "local",
		})
		if err != nil {
			t.Fatalf("CreateUser(history) error = %v", err)
		}
		itemID, resourceName := "opaque-item-id", "display name"
		details, err := json.Marshal(map[string]string{
			"environment_name": environment.Name, "parent_name": parentName,
			"actor_name": actor.DisplayName, "actor_email": actor.Email, "resource_name": resourceName,
		})
		if err != nil {
			t.Fatal(err)
		}
		historical, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: &environmentID, Parent: &parent, ActorKind: "user", ActorID: &actorID,
			Action: "item.replace", ResourceType: "item", ResourceID: &resourceName, ItemID: &itemID,
			Status: "started", RequestID: uuid.NewString(), Details: details, CreatedAt: createdAt,
		})
		if err != nil {
			t.Fatalf("CreateAuditEvent(history) error = %v", err)
		}
		otherEnvironmentID, otherParent, otherItemID := uuid.New(), db.ParentRef{Kind: "other", ID: parent.ID}, "another-opaque-item"
		historical, err = p.FinalizeAuditEvent(ctx, historical.ID, db.AuditEventFinalization{
			Status: "succeeded", Details: json.RawMessage(`{}`), CompletedAt: createdAt.Add(time.Second),
			EnvironmentID: &otherEnvironmentID, Parent: &otherParent, ItemID: &otherItemID, ResourceID: new("other"),
		})
		if err != nil {
			t.Fatalf("FinalizeAuditEvent(history) error = %v", err)
		}
		if historical.EnvironmentID == nil || *historical.EnvironmentID != environmentID || historical.Parent == nil || *historical.Parent != parent || historical.ItemID == nil || *historical.ItemID != itemID || historical.ResourceID == nil || *historical.ResourceID != resourceName {
			t.Fatalf("completion changed known historical scope: %#v", historical)
		}
		if err := p.DetachTestParent(ctx, parent); err != nil {
			t.Fatalf("DetachTestParent(history) error = %v", err)
		}
		if err := p.DeleteEnvironment(ctx, environmentID); err != nil {
			t.Fatalf("DeleteEnvironment(history) error = %v", err)
		}
		if err := p.DeleteUser(ctx, actorID); err != nil {
			t.Fatalf("DeleteUser(history) error = %v", err)
		}
		rows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{
			EnvironmentID: &environmentID, Parent: &parent, ActorID: &actorID, ItemID: itemID, Limit: 1,
		})
		if err != nil {
			t.Fatalf("ListAuditEvents(history) error = %v", err)
		}
		if len(rows) != 1 || !reflect.DeepEqual(rows[0], historical) {
			t.Fatalf("source deletion changed the historical event: %#v", rows)
		}
	})

	t.Run("creation fills the indexed scope and rolls back with its environment", func(t *testing.T) {
		tx, err := p.BeginLocked(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		ctx := db.WithTransaction(t.Context(), tx)
		createdEnvironmentID, createdEventID := uuid.New(), uuid.New()
		environmentKey := createdEnvironmentID.String()
		if _, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: createdEnvironmentID, Name: "Audit query", CreatedAt: createdAt, UpdatedAt: createdAt}); err != nil {
			t.Fatalf("CreateEnvironment(query) error = %v", err)
		}
		started, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: createdEventID, ActorKind: "user", ActorID: &actorID, Action: "environment.create", ResourceType: "environment",
			Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`), CreatedAt: createdAt,
		})
		if err != nil {
			t.Fatalf("CreateAuditEvent(query) error = %v", err)
		}
		if started.EnvironmentID != nil {
			t.Fatalf("started event has an unknown environment: %#v", started)
		}
		if _, err := p.FinalizeAuditEvent(ctx, createdEventID, db.AuditEventFinalization{
			Status: "succeeded", Details: json.RawMessage(`{}`), CompletedAt: createdAt.Add(time.Second), EnvironmentID: &createdEnvironmentID, ResourceID: &environmentKey,
		}); err != nil {
			t.Fatalf("FinalizeAuditEvent(query) error = %v", err)
		}
		filter := db.AuditEventFilter{EnvironmentID: &createdEnvironmentID, Limit: 2}
		rows, err := p.ListAuditEvents(ctx, filter)
		if err != nil {
			t.Fatalf("ListAuditEvents(query) error = %v", err)
		}
		if len(rows) != 1 || rows[0].ID != createdEventID || rows[0].EnvironmentID == nil || *rows[0].EnvironmentID != createdEnvironmentID || rows[0].ResourceID == nil || *rows[0].ResourceID != environmentKey {
			t.Fatalf("environment audit rows = %#v, want the completed creation scope", rows)
		}
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := p.EnvironmentByID(t.Context(), createdEnvironmentID); !errors.Is(err, db.ErrEnvironmentNotFound) {
			t.Fatalf("rolled-back environment lookup: %v", err)
		}
		if rows, err := p.ListAuditEvents(t.Context(), filter); err != nil || len(rows) != 0 {
			t.Fatalf("rolled-back environment audit rows = %#v, error = %v", rows, err)
		}
	})
	t.Run("item completion keeps opaque identifiers and unknown failures", func(t *testing.T) {
		environmentID, parent := uuid.New(), db.ParentRef{Kind: "fixture", ID: uuid.New()}
		opaqueItemID := "opaque%2Fitem=example."
		for _, completion := range []struct {
			status string
			itemID *string
		}{
			{status: "succeeded", itemID: &opaqueItemID},
			{status: "failed"},
		} {
			started, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
				ID: uuid.New(), EnvironmentID: &environmentID, Parent: &parent, ActorKind: "user", ActorID: &actorID,
				Action: "item.create", ResourceType: "item", Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`), CreatedAt: createdAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			if started.ItemID != nil {
				t.Fatalf("started creation has an unknown item: %#v", started)
			}
			finished, err := p.FinalizeAuditEvent(ctx, started.ID, db.AuditEventFinalization{
				Status: completion.status, Details: json.RawMessage(`{}`), CompletedAt: createdAt.Add(time.Second), ItemID: completion.itemID,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(finished.ItemID, completion.itemID) {
				t.Fatalf("%s creation item = %v, want %v", completion.status, finished.ItemID, completion.itemID)
			}
		}
		rows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{EnvironmentID: &environmentID, Parent: &parent, ItemID: opaqueItemID, Limit: 2})
		if err != nil || len(rows) != 1 || rows[0].Status != "succeeded" {
			t.Fatalf("opaque item filter = %#v, %v; want only completed creation", rows, err)
		}
	})
}

func TestAuditRetentionUsesCreationTime(t *testing.T) {
	p := repository(t)
	tx, err := p.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	ctx := db.WithTransaction(t.Context(), tx)
	now, err := p.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const retention = 20 * 24 * time.Hour
	actor := uuid.New()
	for _, status := range []string{"started", "failed", "succeeded"} {
		for _, age := range []time.Duration{retention - time.Minute, retention + time.Minute} {
			event := db.AuditEventRecord{
				ID: uuid.New(), ActorKind: "user", ActorID: &actor, Action: "identity.group.create", ResourceType: "group",
				Status: status, RequestID: uuid.NewString(), Details: []byte("{}"), CreatedAt: now.Add(-age),
			}
			if status != "started" {
				event.CompletedAt = &now
			}
			if _, err := p.CreateAuditEvent(ctx, event); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		keep time.Duration
		want int
	}{{0, 6}, {retention, 3}} {
		if err := p.CleanupAuditEvents(ctx, tc.keep, func(context.Context) error { return errors.New("unexpected continuation") }); err != nil {
			t.Fatal(err)
		}
		events, err := p.ListAuditEvents(ctx, db.AuditEventFilter{ActorID: &actor, Limit: 10})
		if err != nil || len(events) != tc.want || events[tc.want-1].CreatedAt.Before(now.Add(-retention)) && tc.keep != 0 {
			t.Fatalf("retention %v kept unexpected history (%d events): %v", tc.keep, len(events), err)
		}
	}
}

func TestAuditFiltersUseHistoricalSnapshotsAndStableCursors(t *testing.T) {
	p := repository(t)
	ctx := t.Context()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	ctx = db.WithTransaction(ctx, tx)
	actorID := uuid.New()
	email := actorID.String() + "@example.test"
	if _, err := p.CreateUser(ctx, db.UserRecord{ID: actorID, DisplayName: "Operator", Email: email, NormalizedEmail: email, Status: "active", IdentityProvider: "local"}); err != nil {
		t.Fatal(err)
	}
	needle := "Óperations-" + uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(kind, action, status, name string, when time.Time) {
		t.Helper()
		details, err := json.Marshal(map[string]string{"actor_name": name, "resource_name": needle})
		if err != nil {
			t.Fatal(err)
		}
		event := db.AuditEventRecord{
			ID: uuid.New(), ActorKind: kind, Action: action, ResourceType: "user", RequestID: uuid.NewString(),
			Details: details, CreatedAt: when, CompletedAt: &when, Status: status,
		}
		if kind != "system" {
			event.ActorID = &actorID
		}
		if _, err := p.CreateAuditEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	// The same UUID in another actor namespace must remain a separate choice.
	seed("user", "user.create", "succeeded", "Earlier name", now)
	seed("service_account", "user.create", "failed", "Automation", now)
	seed("system", "user.update", "succeeded", "", now)
	seed("user", "user.update", "failed", "Latest name", now.Add(time.Second))
	seed("user", "user.update", "failed", " \t ", now.Add(2*time.Second))
	if err := p.DeleteUser(ctx, actorID); err != nil {
		t.Fatal(err)
	}

	until := now.Add(time.Second)
	base := db.AuditEventFilter{Query: strings.ToLower(needle), CreatedAfter: &now, CreatedBefore: &until, Limit: 2}
	split := now.Add(time.Nanosecond)
	for _, window := range []struct {
		from, to time.Time
		want     int
	}{{now, split, 3}, {split, until, 0}} {
		filter := db.AuditEventFilter{Query: base.Query, CreatedAfter: &window.from, CreatedBefore: &window.to, Limit: 10}
		if events, err := p.ListAuditEvents(ctx, filter); err != nil || len(events) != window.want {
			t.Fatalf("events in [%v, %v) = %d, want %d: %v", window.from, window.to, len(events), window.want, err)
		}
		if actors, err := p.ListAuditFilterChoices(ctx, db.AuditFilterChoiceFilter{Dimension: "actor", Filter: filter, Limit: 10}); err != nil || len(actors) != window.want {
			t.Fatalf("actors in [%v, %v) = %d, want %d: %v", window.from, window.to, len(actors), window.want, err)
		}
	}
	first, err := p.ListAuditEvents(ctx, base)
	if err != nil || len(first) != 2 || first[0].ID.String() <= first[1].ID.String() {
		t.Fatalf("first page = %d rows, %v", len(first), err)
	}
	base.BeforeID, base.BeforeTime = &first[1].ID, &first[1].CreatedAt
	last, err := p.ListAuditEvents(ctx, base)
	if err != nil || len(last) != 1 || last[0].ID.String() >= first[1].ID.String() {
		t.Fatalf("last page = %d rows, %v", len(last), err)
	}
	base.ActorKind, base.ActorID = "user", &actorID
	choices := func(dimension, after string, limit int) []db.AuditFilterChoiceRecord {
		t.Helper()
		rows, err := p.ListAuditFilterChoices(ctx, db.AuditFilterChoiceFilter{Dimension: dimension, Filter: base, AfterValue: after, Limit: limit})
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	actors := choices("actor", "", 2)
	if len(actors) != 2 || actors[0].Value != "service_account:"+actorID.String() || actors[0].Name != "Automation" || actors[1].Value != "system" {
		t.Fatalf("first actor choices = %+v", actors)
	}
	// Labels use the latest safe snapshot even outside the matching dates.
	actors = choices("actor", actors[1].Value, 2)
	if len(actors) != 1 || actors[0].Value != "user:"+actorID.String() || actors[0].Name != "Latest name" {
		t.Fatalf("historical actor choice = %+v", actors)
	}
	base.Action = "user.update"
	if actions := choices("action", "", 100); len(actions) != 1 || actions[0].Value != "user.create" {
		t.Fatalf("action choices retained their own filter or dropped actor scope = %+v", actions)
	}
	base.Action, base.Status = "user.create", "failed"
	if statuses := choices("status", "", 100); len(statuses) != 1 || statuses[0].Value != "succeeded" {
		t.Fatalf("status choices retained their own filter or dropped actor scope = %+v", statuses)
	}
}
