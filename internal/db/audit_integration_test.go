//go:build integration

package db_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

func TestAuditEventsFinalizeAndPreserveHistoricalData(t *testing.T) {
	ctx := context.Background()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	p, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close(ctx) })
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("migrations.Run() error = %v", err)
	}

	sqlDB := p.SQLDB(t)
	rollbackTx, err := p.BeginLocked(ctx, locking.MembershipMutationLockKey)
	if err != nil {
		t.Fatalf("Begin() error = %v", err)
	}
	rolledBack := false
	t.Cleanup(func() {
		if !rolledBack {
			_ = rollbackTx.Rollback(context.Background())
		}
	})
	rollbackContext := db.WithTransaction(ctx, rollbackTx)
	rollbackEnvironmentID, rollbackEventID, rollbackActorID := uuid.New(), uuid.New(), uuid.New()
	rollbackCreatedAt := time.Now().UTC()
	if _, err := p.CreateEnvironment(rollbackContext, db.EnvironmentRecord{ID: rollbackEnvironmentID, Name: "Audit rollback", CreatedAt: rollbackCreatedAt, UpdatedAt: rollbackCreatedAt}); err != nil {
		t.Fatalf("CreateEnvironment(transaction) error = %v", err)
	}
	if _, err := p.CreateAuditEvent(rollbackContext, db.AuditEventRecord{
		ID: rollbackEventID, ActorKind: "user", ActorID: &rollbackActorID, Action: "environment.create", ResourceType: "environment",
		Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{"environment_name":"Audit rollback"}`), CreatedAt: rollbackCreatedAt,
	}); err != nil {
		t.Fatalf("CreateAuditEvent(transaction) error = %v", err)
	}
	transactionEvent, err := p.FinalizeAuditEvent(rollbackContext, rollbackEventID, db.AuditEventFinalization{
		Status: "succeeded", Details: json.RawMessage(`{"outcome":"rolled_back"}`), CompletedAt: rollbackCreatedAt.Add(time.Second), EnvironmentID: &rollbackEnvironmentID,
		ResourceID: new(rollbackEnvironmentID.String()),
	})
	if err != nil {
		t.Fatalf("FinalizeAuditEvent(transaction) error = %v", err)
	}
	var transactionDetails map[string]string
	if err := json.Unmarshal(transactionEvent.Details, &transactionDetails); err != nil {
		t.Fatal(err)
	}
	if transactionDetails["environment_name"] != "Audit rollback" || transactionDetails["outcome"] != "rolled_back" {
		t.Fatalf("transaction details = %#v, want historical name and terminal outcome", transactionDetails)
	}
	if transactionEvent.EnvironmentID == nil || *transactionEvent.EnvironmentID != rollbackEnvironmentID {
		t.Fatalf("transaction environment = %v, want completed scope", transactionEvent.EnvironmentID)
	}
	if transactionEvent.ResourceID == nil || *transactionEvent.ResourceID != rollbackEnvironmentID.String() {
		t.Fatal("audit finalization lost the new resource identifier")
	}
	if err := rollbackTx.Rollback(ctx); err != nil {
		t.Fatalf("Rollback() error = %v", err)
	}
	rolledBack = true
	if _, err := p.EnvironmentByID(ctx, rollbackEnvironmentID); err != db.ErrEnvironmentNotFound {
		t.Fatalf("EnvironmentByID(after rollback) error = %v, want not found", err)
	}
	var rollbackEventCount int
	if err := sqlDB.QueryRowContext(ctx, "select count(*) from audit_events where id = $1", rollbackEventID).Scan(&rollbackEventCount); err != nil {
		t.Fatalf("audit rollback count: %v", err)
	}
	if rollbackEventCount != 0 {
		t.Fatalf("rolled-back audit event count = %d, want 0", rollbackEventCount)
	}

	eventID, actorID := uuid.New(), uuid.New()
	createdAt := time.Now().UTC()
	if _, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: eventID, ActorKind: "user", ActorID: &actorID, Action: "environment.create", ResourceType: "environment",
		Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{"environment_name":"Original name","outcome":"pending"}`), CreatedAt: createdAt,
	}); err != nil {
		t.Fatalf("CreateAuditEvent() error = %v", err)
	}
	finalized, err := p.FinalizeAuditEvent(ctx, eventID, db.AuditEventFinalization{
		Status: "succeeded", Details: json.RawMessage(`{"outcome":"ok"}`), CompletedAt: createdAt.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("FinalizeAuditEvent() error = %v", err)
	}
	var finalizedDetails map[string]string
	if err := json.Unmarshal(finalized.Details, &finalizedDetails); err != nil {
		t.Fatal(err)
	}
	if finalizedDetails["environment_name"] != "Original name" || finalizedDetails["outcome"] != "ok" {
		t.Fatalf("finalized details = %#v, want historical name and terminal outcome", finalizedDetails)
	}
	if _, err := p.FinalizeAuditEvent(ctx, eventID, db.AuditEventFinalization{
		Status: "failed", Details: json.RawMessage(`{"outcome":"again"}`), CompletedAt: createdAt.Add(2 * time.Second),
	}); !errors.Is(err, db.ErrAuditEventNotFound) {
		t.Fatalf("FinalizeAuditEvent(terminal event) error = %v, want not found", err)
	}
	finalizedRows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{ActorID: &actorID, Limit: 1})
	if err != nil {
		t.Fatalf("ListAuditEvents(terminal event) error = %v", err)
	}
	if len(finalizedRows) != 1 || !reflect.DeepEqual(finalizedRows[0], finalized) {
		t.Fatalf("repeated finalization changed the terminal event: %#v", finalizedRows)
	}

	largeEventID := uuid.New()
	startedDetails, terminalDetails := make(map[string]string), make(map[string]string)
	for index := range 20 {
		startedDetails[fmt.Sprintf("start_%02d", index)] = strings.Repeat("a", 2000)
		terminalDetails[fmt.Sprintf("end_%02d", index)] = strings.Repeat("b", 2000)
	}
	startedJSON, err := json.Marshal(startedDetails)
	if err != nil {
		t.Fatal(err)
	}
	terminalJSON, err := json.Marshal(terminalDetails)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: largeEventID, ActorKind: "user", ActorID: &actorID, Action: "environment.create", ResourceType: "environment",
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
	if unchangedStatus != "started" || len(storedDetails) != len(startedDetails) || storedDetails["start_00"] != startedDetails["start_00"] {
		t.Fatal("rejected finalization changed the started event")
	}
	if _, err := p.FinalizeAuditEvent(ctx, largeEventID, db.AuditEventFinalization{
		Status: "succeeded", Details: json.RawMessage(`{"outcome":"ok"}`), CompletedAt: createdAt.Add(time.Second),
	}); err != nil {
		t.Fatalf("FinalizeAuditEvent(within aggregate bound) error = %v", err)
	}
	t.Run("source deletion preserves the complete historical event", func(t *testing.T) {
		environmentID, serverID, actorID := uuid.New(), uuid.New(), uuid.New()
		t.Cleanup(func() {
			_ = p.DeleteServer(ctx, environmentID, serverID)
			_ = p.DeleteEnvironment(ctx, environmentID)
			_ = p.DeleteUser(ctx, actorID)
		})
		environment, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Historical environment", CreatedAt: createdAt, UpdatedAt: createdAt})
		if err != nil {
			t.Fatalf("CreateEnvironment(history) error = %v", err)
		}
		server, err := p.CreateServer(ctx, db.ServerRecord{
			ID: serverID, EnvironmentID: environmentID, Name: "Historical server", ProviderID: "powerdns-authoritative", TargetKey: "fixture", Settings: map[string]string{"base_url": "https://dns.example.test", "server_id": "localhost"},
			EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte("nonce"), Ciphertext: []byte("opaque-test-ciphertext")}},
			CreatedAt:        createdAt, UpdatedAt: createdAt, ConfigurationUpdatedAt: createdAt,
		})
		if err != nil {
			t.Fatalf("CreateServer(history) error = %v", err)
		}
		actor, err := p.CreateUser(ctx, db.UserRecord{
			ID: actorID, Email: actorID.String() + "@example.test", NormalizedEmail: actorID.String() + "@example.test",
			DisplayName: "Historical actor", Status: "active", IdentityProvider: "local", IdentityProviderKind: "local",
		})
		if err != nil {
			t.Fatalf("CreateUser(history) error = %v", err)
		}
		zoneID, rrsetName, rrsetType := "opaque-zone-id", "www.example.test.", "A"
		details, err := json.Marshal(map[string]string{
			"environment_name": environment.Name, "server_name": server.Name,
			"actor_name": actor.DisplayName, "actor_email": actor.Email, "resource_name": rrsetName,
		})
		if err != nil {
			t.Fatal(err)
		}
		historical, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: &environmentID, ServerID: &serverID, ActorKind: "user", ActorID: &actorID,
			Action: "rrset.replace", ResourceType: "rrset", ResourceID: &rrsetName, ZoneID: &zoneID, RRsetName: &rrsetName, RRsetType: &rrsetType,
			Status: "started", RequestID: uuid.NewString(), Details: details, CreatedAt: createdAt,
		})
		if err != nil {
			t.Fatalf("CreateAuditEvent(history) error = %v", err)
		}
		otherEnvironmentID, otherServerID, otherZoneID := uuid.New(), uuid.New(), "another-opaque-zone"
		historical, err = p.FinalizeAuditEvent(ctx, historical.ID, db.AuditEventFinalization{
			Status: "succeeded", Details: json.RawMessage(`{}`), CompletedAt: createdAt.Add(time.Second),
			EnvironmentID: &otherEnvironmentID, ServerID: &otherServerID, ZoneID: &otherZoneID,
		})
		if err != nil {
			t.Fatalf("FinalizeAuditEvent(history) error = %v", err)
		}
		if historical.EnvironmentID == nil || *historical.EnvironmentID != environmentID || historical.ServerID == nil || *historical.ServerID != serverID || historical.ZoneID == nil || *historical.ZoneID != zoneID {
			t.Fatalf("completion changed known historical scope: %#v", historical)
		}
		if err := p.DeleteServer(ctx, environmentID, serverID); err != nil {
			t.Fatalf("DeleteServer(history) error = %v", err)
		}
		if err := p.DeleteEnvironment(ctx, environmentID); err != nil {
			t.Fatalf("DeleteEnvironment(history) error = %v", err)
		}
		if err := p.DeleteUser(ctx, actorID); err != nil {
			t.Fatalf("DeleteUser(history) error = %v", err)
		}
		rows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{
			EnvironmentID: &environmentID, ServerID: &serverID, ActorID: &actorID, ZoneID: zoneID, Limit: 1,
		})
		if err != nil {
			t.Fatalf("ListAuditEvents(history) error = %v", err)
		}
		if len(rows) != 1 || !reflect.DeepEqual(rows[0], historical) {
			t.Fatalf("source deletion changed the historical event: %#v", rows)
		}
	})

	// Creation learns its scope only after the resource exists. Complete it
	// into the indexed scope column and retain it after source deletion.
	createdEnvironmentID, createdEventID, createdActorID := uuid.New(), uuid.New(), uuid.New()
	queryCreatedAt := time.Now().UTC()
	if _, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: createdEnvironmentID, Name: "Audit query", CreatedAt: queryCreatedAt, UpdatedAt: queryCreatedAt}); err != nil {
		t.Fatalf("CreateEnvironment(query) error = %v", err)
	}
	started, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: createdEventID, ActorKind: "user", ActorID: &createdActorID, Action: "environment.create", ResourceType: "environment",
		Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`), CreatedAt: queryCreatedAt,
	})
	if err != nil {
		t.Fatalf("CreateAuditEvent(query) error = %v", err)
	}
	if started.EnvironmentID != nil {
		t.Fatalf("started event has an unknown environment: %#v", started)
	}
	if _, err := p.FinalizeAuditEvent(ctx, createdEventID, db.AuditEventFinalization{
		Status: "succeeded", Details: json.RawMessage(`{}`), CompletedAt: queryCreatedAt.Add(time.Second), EnvironmentID: &createdEnvironmentID,
	}); err != nil {
		t.Fatalf("FinalizeAuditEvent(query) error = %v", err)
	}
	if err := p.DeleteEnvironment(ctx, createdEnvironmentID); err != nil {
		t.Fatalf("DeleteEnvironment(query) error = %v", err)
	}
	rows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{EnvironmentID: &createdEnvironmentID, Limit: 2})
	if err != nil {
		t.Fatalf("ListAuditEvents(query) error = %v", err)
	}
	found := false
	for _, row := range rows {
		if row.ID == createdEventID {
			if row.EnvironmentID == nil || *row.EnvironmentID != createdEnvironmentID {
				t.Fatalf("creation lost its completed environment: %#v", row)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("environment audit rows = %#v, want environment.create event", rows)
	}
	t.Run("zone completion keeps opaque identifiers and unknown failures", func(t *testing.T) {
		environmentID, serverID, actorID := uuid.New(), uuid.New(), uuid.New()
		opaqueZoneID := "opaque%2Fzone=example."
		for _, completion := range []struct {
			status string
			zoneID *string
		}{
			{status: "succeeded", zoneID: &opaqueZoneID},
			{status: "failed"},
		} {
			started, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
				ID: uuid.New(), EnvironmentID: &environmentID, ServerID: &serverID, ActorKind: "user", ActorID: &actorID,
				Action: "zone.create", ResourceType: "zone", Status: "started", RequestID: uuid.NewString(), Details: json.RawMessage(`{}`), CreatedAt: createdAt,
			})
			if err != nil {
				t.Fatal(err)
			}
			if started.ZoneID != nil {
				t.Fatalf("started creation has an unknown zone: %#v", started)
			}
			finished, err := p.FinalizeAuditEvent(ctx, started.ID, db.AuditEventFinalization{
				Status: completion.status, Details: json.RawMessage(`{}`), CompletedAt: createdAt.Add(time.Second), ZoneID: completion.zoneID,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(finished.ZoneID, completion.zoneID) {
				t.Fatalf("%s creation zone = %v, want %v", completion.status, finished.ZoneID, completion.zoneID)
			}
		}
		rows, err := p.ListAuditEvents(ctx, db.AuditEventFilter{EnvironmentID: &environmentID, ServerID: &serverID, ZoneID: opaqueZoneID, Limit: 2})
		if err != nil || len(rows) != 1 || rows[0].Status != "succeeded" {
			t.Fatalf("opaque zone filter = %#v, %v; want only completed creation", rows, err)
		}
	})
}
