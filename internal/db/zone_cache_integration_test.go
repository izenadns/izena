//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestZoneReadOwnership(t *testing.T) {
	first, peer := replicaPools(t)
	s := registerForWork(t, first, "fixture", uuid.NewString())
	alias := registerForWork(t, first, s.ProviderID, s.TargetKey)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	claim := func(pool *db.Pool, refresh bool) db.ZoneRead {
		t.Helper()
		row, err := pool.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build", Refreshing: refresh})
		if err != nil || row.ID == uuid.Nil {
			t.Errorf("claim: %v", err)
		}
		return row
	}
	publish := func(pool *db.Pool, row db.ZoneRead, want bool) {
		t.Helper()
		row.Nonce, row.Ciphertext = []byte{1}, []byte{2}
		if ok, err := pool.PublishZoneRead(ctx, row); err != nil || ok != want {
			t.Fatalf("publication = %v, want %v: %v", ok, want, err)
		}
	}
	// Keep the read pending while a burst arrives from both origins. The
	// assertion does not depend on fitting 100 HTTP requests inside the TTL.
	const readers = 100
	results := make(chan db.ZoneRead, readers)
	for i := range readers {
		pool := []*db.Pool{first, peer}[i%2]
		go func() { results <- claim(pool, false) }()
	}
	abandoned := <-results
	for range readers - 1 {
		if row := <-results; row.ID != abandoned.ID {
			t.Error("two origins claimed the same read")
		}
	}
	// A lost origin has a minute-long request deadline, but its result
	// can't be shared after ten seconds.
	if _, err := first.Exec(ctx, "UPDATE zone_cache SET started_at = started_at - ? WHERE id = ?", (20 * time.Second).Microseconds(), abandoned.ID); err != nil {
		t.Fatal(err)
	}
	recovered := claim(peer, false)
	if recovered.ID == abandoned.ID {
		t.Fatal("joined an abandoned read past its publication window")
	}
	publish(first, abandoned, false)
	publish(peer, recovered, true)
	if row := claim(first, false); row.ID != recovered.ID || len(row.Ciphertext) == 0 {
		t.Fatal("replacement unavailable to the first origin")
	}
	if row, err := first.FindZoneRead(ctx, s.ID, "one", "other build"); err != nil || row.ID != uuid.Nil {
		t.Fatal("crossed a connector revision")
	}
	live := claim(first, true)
	if _, err := peer.FinishZoneRead(ctx, recovered.ID, false); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("refresh did not supersede a prior hit: %v", err)
	}
	if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "previous"}); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("outdated waiter displaced a live refresh: %v", err)
	}
	publish(first, live, true)
	if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: alias.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build", Refreshing: true}); !errors.Is(err, db.ErrZoneReadBusy) {
		t.Fatalf("alias displaced a refresh before delivery: %v", err)
	}
	if ttl, err := first.FinishZoneRead(ctx, live.ID, true); err != nil || ttl <= 0 {
		t.Fatalf("deliver refresh: %v, %v", ttl, err)
	}
	id := startDNSAudit(t, first, alias, "zone.notify")
	withDNSMutation(t, first, alias, id, db.MaintenanceDispatch, func(locked context.Context) error {
		if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build"}); !errors.Is(err, db.ErrZoneReadBusy) {
			t.Fatalf("did not defer browsing during alias maintenance: %v", err)
		}
		states, err := peer.InventoryRevisions(ctx, []uuid.UUID{s.ID})
		if err != nil || states[s.ID].Suppressed || states[s.ID].Generation != 1 {
			t.Fatalf("maintenance interrupted inventory: %v, %v", states, err)
		}
		return first.FinishDNSDispatch(locked, id, db.DispatchApplied, func(context.Context) error { return nil })
	})
	unrelated := claim(first, false)
	id = startDNSAudit(t, first, alias, "rrset.replace")
	withScopedDNSMutation(t, first, alias, id, db.InventoryDispatch, "two", func(locked context.Context) error {
		publish(peer, unrelated, true)
		if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "two", ID: uuid.New(), Revision: "build"}); !errors.Is(err, db.ErrZoneReadBusy) {
			t.Fatalf("allowed a fill during a record edit on an alias: %v", err)
		}
		return first.FinishDNSDispatch(locked, id, db.DispatchApplied, func(context.Context) error { return nil })
	})
	if _, err := peer.FinishZoneRead(ctx, unrelated.ID, false); err != nil {
		t.Fatalf("unrelated fill did not survive record edit: %v", err)
	}
	fresh := claim(first, true)
	id = startDNSAudit(t, first, alias, "zone.update")
	withDNSMutation(t, first, alias, id, db.InventoryDispatch, func(_ context.Context) error {
		publish(peer, fresh, false)
		if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build"}); !errors.Is(err, db.ErrZoneReadBusy) {
			t.Fatalf("did not defer browsing during an interrupted alias write: %v", err)
		}
		return nil
	})
}
