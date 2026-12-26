//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestStorageAttachmentAndAliases(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	survivor := registerForWork(t, p, uuid.NewString(), "first")
	alias := registerForWork(t, p, survivor.ProviderID, "first")
	peer := survivor
	peer.ID, peer.Name, peer.TargetKey = uuid.New(), "peer", "second"
	survivor.StorageConfirmed = true
	survivor.Members = []db.ServerEndpoint{survivor.Endpoint(), peer.Endpoint()}
	attach := func() error {
		return p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, survivor) })
	}
	id := startDNSEvent(t, p, alias, "zone.delete")
	withDispatch(t, p, alias, id, db.DeleteDispatch, "one", func(context.Context, db.DNSDispatch) error { return nil })
	if err := attach(); !errors.Is(err, db.ErrDispatchBusy) {
		t.Fatalf("changed routes during pending deletion: %v", err)
	}
	if _, err := p.Exec(ctx, "UPDATE dns_dispatch_targets SET deadline=0 WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, "UPDATE servers SET invalid_binding = TRUE WHERE id = ?", alias.ID); err != nil {
		t.Fatal(err)
	}
	if err := attach(); !errors.Is(err, db.ErrServerConflict) {
		t.Fatalf("converted invalid alias: %v", err)
	}
	if _, err := p.Exec(ctx, "UPDATE servers SET invalid_binding = FALSE WHERE id = ?", alias.ID); err != nil {
		t.Fatal(err)
	}
	// A scheduled probe can finish between validating an attachment
	// and acquiring its row locks. Do not lose that newer diagnosis.
	changed := survivor
	changed.Members = nil
	now := time.Now().UTC()
	changed.LastTestedAt, changed.LastTestStatus = &now, new("failed")
	updated, err := p.UpdateServerDiagnostics(ctx, changed, db.ServerDiagnosticsRevision{
		UpdatedAt: survivor.UpdatedAt, ConfigurationUpdatedAt: survivor.ConfigurationUpdatedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := attach(); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("attached using stale health: %v", err)
	}
	survivor.LastTestedAt = updated.LastTestedAt
	old, err := p.ClaimZoneRead(ctx, db.ZoneRead{ID: uuid.New(), ServerID: alias.ID, ZoneKey: "zone", Revision: "first"})
	if err != nil || old.ID == uuid.Nil {
		t.Fatalf("claim: %v", err)
	}
	if err := attach(); err != nil {
		t.Fatal(err)
	}
	old.Nonce, old.Ciphertext = []byte{1}, []byte{2}
	if err := p.PublishZoneRead(ctx, old, uuid.Nil, 0); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("obsolete read published: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	linked, err := p.ServerByID(ctx, alias.ID)
	if err != nil || linked.TargetKey != survivor.TargetKey || len(linked.Members) != 1 || linked.Members[0].TargetKey != "first" {
		t.Fatalf("lost alias binding: %v", err)
	}
	latest, err := p.ServerByID(ctx, survivor.ID)
	if err != nil || len(latest.Members) != 2 {
		t.Fatalf("missing members: %v", err)
	}
	latest.Members = latest.Members[1:]
	if err := p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, latest) }); !errors.Is(err, db.ErrServerConflict) {
		t.Fatalf("removed the alias's only verified binding: %v", err)
	}
	latest.Members = []db.ServerEndpoint{survivor.Endpoint()}
	if err := p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, latest) }); err != nil {
		t.Fatal(err)
	}
	// A storage dispute cannot be bypassed via a differently named registration.
	latest, err = p.ServerByID(ctx, survivor.ID)
	if err != nil {
		t.Fatal(err)
	}
	latest.StorageConfirmed = false
	if err := p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, latest) }); err != nil {
		t.Fatal(err)
	}
	suspended, err := p.ServerByID(ctx, alias.ID)
	if err != nil || suspended.StorageConfirmed || suspended.LastTestStatus == nil || *suspended.LastTestStatus != "failed" {
		t.Fatal("withdrawal left an active alias")
	}
	// An old endpoint URL cannot silently inherit a shared target on re-registration.
	peer.ID, peer.Name = uuid.New(), "reconnected"
	if _, err := p.CreateServer(ctx, peer); !errors.Is(err, db.ErrServerConflict) {
		t.Fatalf("unvalidated reuse of retired endpoint: %v", err)
	}
}

func TestStorageHasOneMembershipAndRecoveryPoint(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	first := registerForWork(t, p, uuid.NewString(), "primary")
	second := registerForWork(t, p, first.ProviderID, "primary")
	load := func(id uuid.UUID) db.ServerRecord {
		row, err := p.ServerByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	attach := func(row db.ServerRecord, key string) error {
		row.StorageConfirmed, row.LastTestStatus = true, new("passed")
		row.Members = append(row.MembersOrSelf(), db.ServerEndpoint{ID: uuid.New(), TargetKey: key, Name: key, LastTestStatus: new("passed")})
		return p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, row) })
	}
	if err := attach(first, "peer"); err != nil {
		t.Fatal(err)
	}
	if err := attach(load(second.ID), "other"); !errors.Is(err, db.ErrServerConflict) {
		t.Fatalf("overlapping membership accepted: %v", err)
	}
	dispute := func(row db.ServerRecord, revision *db.InventoryRevision) error {
		expected := db.ServerDiagnosticsRevision{UpdatedAt: row.UpdatedAt, ConfigurationUpdatedAt: row.ConfigurationUpdatedAt, MatchLastTestedAt: true, LastTestedAt: row.LastTestedAt, WithdrawStorage: row.StorageConfirmed, CatalogRevision: revision}
		row.StorageConfirmed, row.LastTestedAt = false, new(time.Now().UTC())
		row.Members[1].LastTestStatus, row.Members[1].LastTestCode = new("failed"), new("storage_mismatch")
		_, err := p.UpdateServerDiagnostics(ctx, row, expected)
		return err
	}
	// Both probes started before either published its result.
	first, second = load(first.ID), load(second.ID)
	if err := dispute(load(first.ID), &db.InventoryRevision{ServerID: first.ID}); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("withdrew storage on a stale catalog comparison: %v", err)
	}
	if err := dispute(first, nil); err != nil {
		t.Fatal(err)
	}
	expected := db.ServerDiagnosticsRevision{UpdatedAt: second.UpdatedAt, ConfigurationUpdatedAt: second.ConfigurationUpdatedAt, MatchLastTestedAt: true, LastTestedAt: second.LastTestedAt}
	second.LastTestStatus, second.Members[0].LastTestStatus = new("passed"), new("passed")
	if _, err := p.UpdateServerDiagnostics(ctx, second, expected); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("stale alias probe restored a withdrawn route: %v", err)
	}
	if alias := load(second.ID); alias.StorageConfirmed || alias.StorageMismatch() || !load(first.ID).StorageMismatch() {
		t.Fatal("expected one disputed registration and one suspended alias")
	}
}

func TestSurvivorKeepsCatalogOnlyDuringTransportOutage(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, p, uuid.NewString(), "primary")
	row.StorageConfirmed, row.LastTestStatus = true, new("passed")
	row.Members = []db.ServerEndpoint{row.Endpoint(), {ID: uuid.New(), TargetKey: "peer", Name: "peer", LastTestStatus: new("passed")}}
	if err := p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, row) }); err != nil {
		t.Fatal(err)
	}
	row, err := p.ServerByID(ctx, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	a := dbtest.ClaimInventory(t, p, row, 17)
	if err := p.CompleteServerWork(ctx, a, time.Minute, false, func(ctx context.Context) error {
		return p.SaveInventoryCounts(ctx, inventoryReport(a))
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	read, err := p.ClaimZoneRead(ctx, db.ZoneRead{ID: uuid.New(), ServerID: row.ID, ZoneKey: "zone", Revision: "build"})
	if err != nil {
		t.Fatal(err)
	}
	read.Nonce, read.Ciphertext = []byte{1}, []byte{2}
	for _, code := range []string{"unavailable", "storage_mismatch"} {
		expected := db.ServerDiagnosticsRevision{UpdatedAt: row.UpdatedAt, ConfigurationUpdatedAt: row.ConfigurationUpdatedAt, MatchLastTestedAt: true, LastTestedAt: row.LastTestedAt}
		row.Members[1].LastTestStatus, row.Members[1].LastTestCode, row.LastTestedAt = new("failed"), &code, new(time.Now().UTC())
		row, err = p.UpdateServerDiagnostics(ctx, row, expected)
		if err != nil || !row.IsRouteEligible(row.ID) {
			t.Fatalf("survivor after %s: %v", code, err)
		}
		if code == "unavailable" {
			if err := p.PublishZoneRead(ctx, read, row.Members[1].ID, 0); !errors.Is(err, db.ErrServerChanged) {
				t.Fatalf("a late read published after its endpoint was excluded: %v", err)
			}
			if err := p.PublishZoneRead(ctx, read, row.ID, 0); err != nil {
				t.Fatalf("survivor lost its claim: %v", err)
			}
		}
		reports, err := p.ReadServerReports(ctx, row.EnvironmentID, []uuid.UUID{row.ID})
		if err != nil || (len(reports) == 1) != (code == "unavailable") {
			t.Fatalf("after %s: %d reports, %v", code, len(reports), err)
		}
	}
	dbtest.ClaimInventory(t, p, row, 18)
}

func TestZoneConditionsRemainUntilLastAliasRetires(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	first := registerForWork(t, pool, uuid.NewString(), "shared")
	alias := registerForWork(t, pool, first.ProviderID, first.TargetKey)
	sibling := registerForWork(t, pool, first.ProviderID, first.TargetKey+":east")
	key := "zone-context:" + first.ProviderID + ":" + first.TargetKey + ":zone"
	siblingKey := "zone-context:" + first.ProviderID + ":" + sibling.TargetKey + ":zone"
	if err := pool.SaveState(ctx, siblingKey, []byte("other")); err != nil {
		t.Fatal(err)
	}
	if err := pool.SaveState(ctx, key, []byte("marker")); err != nil {
		t.Fatal(err)
	}
	for i, r := range []db.ServerRecord{first, alias} {
		if err := pool.DeleteServer(ctx, r.EnvironmentID, r.ID); err != nil {
			t.Fatal(err)
		}
		states, err := pool.LoadStates(ctx, key, siblingKey)
		if string(states[siblingKey]) != "other" {
			t.Fatal("retiring a shorter target erased its sibling marker")
		}
		if err != nil || (len(states[key]) != 0) != (i == 0) {
			t.Fatalf("marker after deleting registration %d: %v %v", i, states, err)
		}
	}
}

func TestTransferListenersAreExclusivePerEnvironment(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	first := registerForWork(t, p, uuid.NewString(), "first")
	second := first
	second.ID, second.Name, second.TargetKey = uuid.New(), "second", "second"
	if _, err := p.CreateServer(ctx, second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.DeleteServer(context.WithoutCancel(ctx), second.EnvironmentID, second.ID) })
	other := registerForWork(t, p, first.ProviderID, "other")
	set := func(s db.ServerRecord, address string) error {
		return p.ReplaceTransferListeners(ctx, s.EnvironmentID, s.ID, []string{address})
	}
	for _, s := range []db.ServerRecord{first, other} {
		if err := set(s, "192.0.2.1:53"); err != nil {
			t.Fatal(err)
		}
	}
	if err := set(second, "192.0.2.2:53"); err != nil {
		t.Fatal(err)
	}
	if err := set(second, "192.0.2.1:53"); !errors.Is(err, db.ErrServerConflict) {
		t.Fatalf("conflicting listener: %v", err)
	}
	listeners, err := p.TransferListeners(ctx, first.EnvironmentID, nil)
	if err != nil || len(listeners) != 2 || listeners[1].ServerID != second.ID || listeners[1].Address != "192.0.2.2:53" {
		t.Fatalf("failed transfer listener update did not roll back: %v", err)
	}
	visible, err := p.TransferListeners(ctx, first.EnvironmentID, []uuid.UUID{second.ID})
	if err != nil || len(visible) != 1 || visible[0].ServerID != second.ID {
		t.Fatalf("scoped listeners: %v, %v", visible, err)
	}
	if none, err := p.TransferListeners(ctx, first.EnvironmentID, []uuid.UUID{}); err != nil || len(none) != 0 {
		t.Fatalf("empty scope: %v, %v", none, err)
	}
}

func TestAttachDuringInventoryWithdrawal(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	p := dbtest.Open(t, url, 4)
	alias := registerForWork(t, p, uuid.NewString(), "second")
	keep := registerForWork(t, p, alias.ProviderID, "second")
	if alias.ID.String() > keep.ID.String() {
		alias, keep = keep, alias
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	keep.StorageConfirmed = true
	keep.Members = []db.ServerEndpoint{keep.Endpoint(), {ID: uuid.New(), Name: "peer", TargetKey: "peer"}}

	// Both operations must lock existing aliases in the same order.
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT id FROM servers WHERE id = ? FOR NO KEY UPDATE", alias.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- p.Lock(ctx, func(ctx context.Context) error { return p.SaveMembers(ctx, keep) })
	}()
	if err := waitForBlockedPeer(ctx, tx); err != nil {
		t.Fatal(err)
	}
	err = p.WithdrawCheckpointZone(db.WithTransaction(ctx, tx), db.ServerAttempt{ServerID: alias.ID}, "one", "", false)
	_ = tx.Rollback(ctx)
	if attach := <-done; err != nil || attach != nil {
		t.Fatalf("inventory: %v, attachment: %v", err, attach)
	}
}
