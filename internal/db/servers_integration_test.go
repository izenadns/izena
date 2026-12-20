//go:build integration

package db_test

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestServerPersistenceRejectsStaleWritesAndPaginatesHealth(t *testing.T) {
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	ctx := context.WithoutCancel(t.Context())

	environmentID := uuid.New()
	environmentCreatedAt := time.Now().UTC()
	if _, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Server integration", CreatedAt: environmentCreatedAt, UpdatedAt: environmentCreatedAt}); err != nil {
		t.Fatalf("CreateEnvironment() error = %v", err)
	}
	t.Run("environment pages filter before count and offset", func(t *testing.T) {
		first, second := uuid.New(), uuid.New()
		createdAt := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
		updatedAt := time.Date(2021, 2, 3, 4, 5, 6, 0, time.UTC)
		for _, id := range []uuid.UUID{first, second} {
			created, err := p.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: "literal_%" + id.String(), CreatedAt: createdAt, UpdatedAt: updatedAt})
			if err != nil {
				t.Fatal(err)
			}
			if !created.CreatedAt.Equal(createdAt) || !created.UpdatedAt.Equal(updatedAt) {
				t.Fatalf("created environment timestamps = %s / %s, want supplied %s / %s", created.CreatedAt, created.UpdatedAt, createdAt, updatedAt)
			}
			t.Cleanup(func() { _ = p.DeleteEnvironment(ctx, id) })
		}
		items, total, err := p.ListEnvironments(ctx, "literal_%", []uuid.UUID{first, second}, nil, 1, 1)
		if err != nil || len(items) != 1 || total != 2 {
			t.Fatalf("filtered environment page = %v, %d, %v", items, total, err)
		}
		items, total, err = p.ListEnvironments(ctx, "", []uuid.UUID{}, nil, 100, 0)
		if err != nil || len(items) != 0 || total != 0 {
			t.Fatalf("empty visibility = %v, %d, %v", items, total, err)
		}
		items, total, err = p.ListEnvironments(ctx, first.String(), nil, nil, 100, 0)
		if err != nil || len(items) != 1 || total != 1 || items[0].ID != first {
			t.Fatalf("unrestricted search = %v, %d, %v", items, total, err)
		}
		updatedAt = updatedAt.Add(time.Hour)
		updated, err := p.UpdateEnvironment(ctx, db.EnvironmentRecord{ID: first, Name: "Renamed", UpdatedAt: updatedAt})
		if err != nil {
			t.Fatal(err)
		}
		if !updated.CreatedAt.Equal(createdAt) || !updated.UpdatedAt.Equal(updatedAt) {
			t.Fatalf("updated environment timestamps = %s / %s, want preserved creation and supplied update", updated.CreatedAt, updated.UpdatedAt)
		}
	})

	t.Cleanup(func() { _ = p.DeleteEnvironment(ctx, environmentID) })

	if err := p.DeleteEnvironment(ctx, uuid.New()); !errors.Is(err, db.ErrEnvironmentNotFound) {
		t.Fatalf("delete missing environment = %v, want not found", err)
	}

	serverID := uuid.New()
	// Exercise the database round trip with sub-microsecond input.
	now := time.Now().UTC().Truncate(time.Microsecond).Add(time.Nanosecond)
	created, err := p.CreateServer(ctx, db.ServerRecord{
		ID: serverID, EnvironmentID: environmentID, Name: "primary", ProviderID: "fixture-rrsets", TargetKey: "fixture", Settings: map[string]string{"base_url": "https://dns.example.test", "server_id": "localhost"},
		EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte("nonce"), Ciphertext: []byte("opaque-test-ciphertext")}},
		CreatedAt:        now, UpdatedAt: now, ConfigurationUpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateServer() error = %v", err)
	}
	if created.ConfigurationUpdatedAt.IsZero() {
		t.Fatal("CreateServer() returned an empty configuration revision")
	}
	if err := p.DeleteEnvironment(ctx, environmentID); !errors.Is(err, db.ErrEnvironmentDependencies) {
		t.Fatalf("delete environment with a server = %v, want dependency conflict", err)
	}
	t.Run("scoped ancestor requires a matching live registration", func(t *testing.T) {
		scoped := []db.ServerRegistration{
			{ID: serverID, EnvironmentID: environmentID},
			{ID: uuid.New(), EnvironmentID: environmentID},
			{ID: serverID, EnvironmentID: uuid.New()},
		}
		items, total, err := p.ListEnvironments(ctx, "Server integration", nil, scoped, 1, 0)
		if err != nil || total != 1 || len(items) != 1 || items[0].ID != environmentID {
			t.Fatalf("live scoped page = %v, %d, %v", items, total, err)
		}
		items, total, err = p.ListEnvironments(ctx, "", nil, scoped[1:], 1, 0)
		if err != nil || total != 0 || len(items) != 0 {
			t.Fatalf("detached or mismatched scopes = %v, %d, %v", items, total, err)
		}
	})
	diagnostic := created
	status, code := "passed", "ok"
	diagnostic.LastTestStatus = &status
	diagnostic.LastTestCode = &code
	diagnostic.LastTestedAt = &now
	diagnostic.UpdatedAt = now.Add(time.Second)
	updated, err := p.UpdateServerDiagnostics(ctx, diagnostic, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: created.ConfigurationUpdatedAt, MatchLastTestedAt: true})
	if err != nil {
		t.Fatalf("UpdateServerDiagnostics() error = %v", err)
	}
	if !updated.ConfigurationUpdatedAt.Equal(created.ConfigurationUpdatedAt) {
		t.Fatalf("diagnostics changed configuration revision from %v to %v", created.ConfigurationUpdatedAt, updated.ConfigurationUpdatedAt)
	}
	t.Run("renaming retains diagnostics and settings", func(t *testing.T) {
		metadata := updated
		metadata.Name = "renamed"
		metadata.UpdatedAt = updated.UpdatedAt.Add(time.Millisecond)
		value, err := p.UpdateServerName(ctx, metadata)
		if err != nil {
			t.Fatal(err)
		}
		if value.LastTestStatus == nil || *value.LastTestStatus != status || value.LastTestCode == nil || *value.LastTestCode != code ||
			value.LastTestedAt == nil || !value.LastTestedAt.Equal(*updated.LastTestedAt) || !value.ConfigurationUpdatedAt.Equal(updated.ConfigurationUpdatedAt) {
			t.Fatal("renaming discarded the diagnostics or configuration revision")
		}
		if !maps.Equal(value.Settings, updated.Settings) || !bytes.Equal(value.EncryptedSecrets["api_key"].Ciphertext, updated.EncryptedSecrets["api_key"].Ciphertext) ||
			value.Name != metadata.Name {
			t.Fatal("renaming changed the connection configuration")
		}
		updated = value
	})
	staleDiagnostic := diagnostic
	failed := "failed"
	staleDiagnostic.LastTestStatus = &failed
	if _, err := p.UpdateServerDiagnostics(ctx, staleDiagnostic, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: created.ConfigurationUpdatedAt, MatchLastTestedAt: true}); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("stale untested diagnostic revision = %v, want conflict", err)
	}
	latest, err := p.ServerByID(ctx, serverID)
	if err != nil || latest.LastTestStatus == nil || *latest.LastTestStatus != "passed" {
		t.Fatal("stale background write changed newer diagnostics")
	}
	freshDiagnostic := updated
	checkedAgain := now.Add(500 * time.Millisecond)
	freshDiagnostic.LastTestedAt = &checkedAgain
	freshDiagnostic.UpdatedAt = created.UpdatedAt
	updated, err = p.UpdateServerDiagnostics(ctx, freshDiagnostic, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: updated.ConfigurationUpdatedAt, LastTestedAt: updated.LastTestedAt, MatchLastTestedAt: true})
	if err != nil {
		t.Fatalf("matching observed diagnostic revision = %v", err)
	}
	if !updated.UpdatedAt.Equal(latest.UpdatedAt) {
		t.Fatal("background diagnostics replaced newer persisted metadata time")
	}
	concurrent := updated
	concurrent.Name = "concurrent"
	concurrent.Settings = maps.Clone(updated.Settings)
	concurrent.Settings["ca_bundle_pem"] = "configured private CA"
	concurrent.UpdatedAt = now.Add(2 * time.Second)
	concurrent.ConfigurationUpdatedAt = concurrent.UpdatedAt
	if _, err := p.UpdateServer(ctx, concurrent, updated.UpdatedAt, updated.ConfigurationUpdatedAt, true); err != nil {
		t.Fatalf("concurrent server update: %v", err)
	}
	stale := created
	stale.Name = "stale"
	stale.UpdatedAt = now.Add(3 * time.Second)
	if _, err := p.UpdateServer(ctx, stale, created.UpdatedAt, created.ConfigurationUpdatedAt, true); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("stale server update error = %v, want db.ErrServerChanged", err)
	}
	current, err := p.ServerByID(ctx, serverID)
	if err != nil {
		t.Fatalf("ServerByID(after stale update) error = %v", err)
	}
	if current.Name != concurrent.Name || !maps.Equal(current.Settings, concurrent.Settings) {
		t.Fatal("stale update changed the stored name or settings")
	}
	if _, err := p.UpdateServerDiagnostics(ctx, diagnostic, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: updated.ConfigurationUpdatedAt}); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("stale diagnostics update error = %v, want db.ErrServerChanged", err)
	}
	t.Run("explicit metadata uses the current connection", func(t *testing.T) {
		observed := current
		observed.LastTestStatus, observed.LastTestCode = &status, &code
		observed.LastTestedAt, observed.UpdatedAt = &now, now.Add(3*time.Second)
		if _, err := p.UpdateServerDiagnostics(ctx, observed, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: current.ConfigurationUpdatedAt}); err != nil {
			t.Fatal(err)
		}
		restored := created
		restored.UpdatedAt = now.Add(4 * time.Second)
		value, err := p.UpdateServer(ctx, restored, current.UpdatedAt, current.ConfigurationUpdatedAt, false)
		if err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(value.Settings, created.Settings) || value.Name != current.Name {
			t.Fatal("explicit metadata was dropped or overwrote an omitted field")
		}
		if value.LastTestStatus != nil || value.LastTestCode != nil || value.LastTestedAt != nil || value.ConfigurationUpdatedAt.Equal(current.ConfigurationUpdatedAt) {
			t.Fatal("changing the current connection retained stale diagnostics")
		}
	})
	renamed, err := p.ServerByID(ctx, serverID)
	if err != nil {
		t.Fatalf("ServerByID() error = %v", err)
	}
	if renamed.Name != concurrent.Name {
		t.Fatalf("ServerByID() name = %q, want %q", renamed.Name, concurrent.Name)
	}
	items, total, err := p.ListServersByEnvironment(ctx, environmentID, nil, 10, 0)
	if err != nil || len(items) != 1 || total != 1 {
		t.Fatalf("ListServersByEnvironment() = %d items, total %d, %v", len(items), total, err)
	}
	second := created
	second.ID, second.Name = uuid.New(), "Second health page connection"
	if _, err := p.CreateServer(ctx, second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.DeleteServer(ctx, environmentID, second.ID) })
	for offset, want := range []uuid.UUID{second.ID, serverID} {
		items, total, err = p.ListServersByEnvironment(ctx, environmentID, nil, 1, offset)
		if err != nil || total != 2 || len(items) != 1 || items[0].ID != want {
			t.Fatalf("server page at offset %d = %v, total %d, %v; want server %s", offset, items, total, err, want)
		}
	}
	allowedIDs := []uuid.UUID{second.ID, uuid.New()}
	items, total, err = p.ListServersByEnvironment(ctx, environmentID, allowedIDs, 1, 0)
	if err != nil || len(items) != 1 || items[0].ID != second.ID || total != 1 {
		t.Fatalf("allowed server page = %d items, total %d, %v; want only the allowed server", len(items), total, err)
	}
	items, total, err = p.ListServersByEnvironment(ctx, environmentID, allowedIDs, 1, 1)
	if err != nil || len(items) != 0 || total != 1 {
		t.Fatalf("past allowed servers = %d items, total %d, %v; want an empty page with total 1", len(items), total, err)
	}
	items, total, err = p.ListServersByEnvironment(ctx, environmentID, []uuid.UUID{}, 10, 0)
	if err != nil || len(items) != 0 || total != 0 {
		t.Fatalf("empty server allowlist = %d items, total %d, %v", len(items), total, err)
	}
	cursor := uuid.Nil
	seen := map[uuid.UUID]bool{}
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber > 10000 {
			t.Fatal("health keyset listing failed to terminate")
		}
		page, err := p.ListServerBatch(ctx, cursor, 2)
		if err != nil || len(page) > 2 {
			t.Fatalf("health keyset page size = %d, error = %v", len(page), err)
		}
		if len(page) == 0 {
			break
		}
		for _, record := range page {
			if bytes.Compare(record.ID[:], cursor[:]) <= 0 || seen[record.ID] {
				t.Fatal("health keyset page repeated or reordered a connection")
			}
			cursor, seen[record.ID] = record.ID, true
		}
	}
	if !seen[created.ID] || !seen[second.ID] {
		t.Fatal("health keyset listing skipped a configured connection")
	}
	for _, limit := range []int{0, 129} {
		if _, err := p.ListServerBatch(ctx, uuid.Nil, limit); !errors.Is(err, db.ErrInvalidServer) {
			t.Fatalf("unbounded health page accepted: %v", err)
		}
	}
	actorID := uuid.New()
	complete := now.Add(time.Second)
	if _, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{
		ID: uuid.New(), EnvironmentID: &environmentID, ActorKind: "user", ActorID: &actorID,
		Action: "server.detach", ResourceType: "server", ServerID: &serverID,
		Status: "succeeded", RequestID: uuid.NewString(), Details: []byte(`{"server_name":"primary"}`),
		CreatedAt: now, CompletedAt: &complete,
	}); err != nil {
		t.Fatalf("insert audit event: %v", err)
	}
	if err := p.DeleteServer(ctx, environmentID, serverID); err != nil {
		t.Fatalf("DeleteServer() error = %v", err)
	}
	if _, err := p.ServerByID(ctx, serverID); err != db.ErrServerNotFound {
		t.Fatalf("ServerByID(after delete) error = %v, want not found", err)
	}
	events, err := p.ListAuditEvents(ctx, db.AuditEventFilter{ActorID: &actorID, Limit: 1})
	if err != nil || len(events) != 1 {
		t.Fatalf("read audit event after detach: %v", err)
	}
	if events[0].ServerID == nil || *events[0].ServerID != serverID || !strings.Contains(string(events[0].Details), "server_name") {
		t.Fatal("audit event lost the historical server identifier or name")
	}
}
