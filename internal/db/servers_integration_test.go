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
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestServerPersistenceRejectsStaleWritesAndPaginatesHealth(t *testing.T) {
	ctx := context.Background()
	p, err := db.NewPool(integrationDatabaseURL(t), config.DatabaseConfig{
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
	if err := migrations.NewRunnerWithTimeout(p, 20*time.Second).Run(ctx); err != nil {
		t.Fatalf("migrations.Run() error = %v", err)
	}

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
		items, total, err := p.ListEnvironments(ctx, "literal_%", []uuid.UUID{first, second}, 1, 1)
		if err != nil || len(items) != 1 || total != 2 {
			t.Fatalf("filtered environment page = %v, %d, %v", items, total, err)
		}
		items, total, err = p.ListEnvironments(ctx, "", []uuid.UUID{}, 100, 0)
		if err != nil || len(items) != 0 || total != 0 {
			t.Fatalf("empty visibility = %v, %d, %v", items, total, err)
		}
		items, total, err = p.ListEnvironments(ctx, first.String(), nil, 100, 0)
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

	for _, id := range []uuid.UUID{environmentID, uuid.New()} {
		if hasServers, err := p.EnvironmentHasServers(ctx, id); err != nil || hasServers {
			t.Fatalf("empty or missing environment has servers = %t, %v", hasServers, err)
		}
	}

	serverID := uuid.New()
	// Exercise the database round trip with sub-microsecond input.
	now := time.Now().UTC().Truncate(time.Microsecond).Add(time.Nanosecond)
	created, err := p.CreateServer(ctx, db.ServerRecord{
		ID: serverID, EnvironmentID: environmentID, Name: "primary", ProviderID: "powerdns-authoritative", TargetKey: "fixture", Settings: map[string]string{"base_url": "https://dns.example.test", "server_id": "localhost"},
		EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte("nonce"), Ciphertext: []byte("opaque-test-ciphertext")}},
		CreatedAt:        now, UpdatedAt: now, ConfigurationUpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("CreateServer() error = %v", err)
	}
	if created.ConfigurationUpdatedAt.IsZero() {
		t.Fatal("CreateServer() returned an empty configuration revision")
	}
	if hasServers, err := p.EnvironmentHasServers(ctx, environmentID); err != nil || !hasServers {
		t.Fatalf("populated environment has servers = %t, %v", hasServers, err)
	}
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
	second.ID, second.Name = uuid.New(), "second health page connection"
	if _, err := p.CreateServer(ctx, second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.DeleteServer(ctx, environmentID, second.ID) })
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
		page, err := p.ListServerHealthBatch(ctx, cursor, 2)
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
		if _, err := p.ListServerHealthBatch(ctx, uuid.Nil, limit); !errors.Is(err, db.ErrInvalidServer) {
			t.Fatalf("unbounded health page accepted: %v", err)
		}
	}
	auditID := uuid.New()
	actorID := uuid.New()
	if _, err := p.Exec(ctx, `insert into izena.audit_events (id, environment_id, actor_kind, actor_id, action, resource_type, resource_id, server_id, status, request_id, details, created_at, completed_at) values ($1, $2, 'user', $3, 'server.detach', 'server', $4, $5, 'succeeded', $6, $7::jsonb, $8, $9)`, auditID, environmentID, actorID, serverID.String(), serverID, uuid.NewString(), `{"server_name":"primary"}`, now, now.Add(time.Second)); err != nil {
		t.Fatalf("insert audit event: %v", err)
	}
	if err := p.DeleteServer(ctx, environmentID, serverID); err != nil {
		t.Fatalf("DeleteServer() error = %v", err)
	}
	if _, err := p.ServerByID(ctx, serverID); err != db.ErrServerNotFound {
		t.Fatalf("ServerByID(after delete) error = %v, want not found", err)
	}
	var detachedServer pgtype.UUID
	var details []byte
	if err := p.QueryRow(ctx, "select server_id, details from izena.audit_events where id = $1", auditID).Scan(&detachedServer, &details); err != nil {
		t.Fatalf("read audit event after detach: %v", err)
	}
	if !detachedServer.Valid || uuid.UUID(detachedServer.Bytes) != serverID || !strings.Contains(string(details), "server_name") {
		t.Fatalf("audit event after detach = server reference %v, details %q; want original server identifier and name retained", detachedServer, details)
	}
}
