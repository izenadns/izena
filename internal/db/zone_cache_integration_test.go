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
		err := pool.PublishZoneRead(ctx, row, uuid.Nil, 0)
		if want && err != nil || !want && !errors.Is(err, db.ErrServerChanged) {
			t.Fatalf("published=%t expected, got %v", want, err)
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
	now, err := first.DatabaseTime(ctx)
	if err != nil || abandoned.ExpiresAt > now.Add(10*time.Second).UnixMicro() {
		t.Fatalf("reservation outlived its publication window: %v", err)
	}
	if _, err := first.Exec(ctx, "UPDATE zone_cache SET expires_at = 0 WHERE id = ?", abandoned.ID); err != nil {
		t.Fatal(err)
	}
	// A sweep may run before a slow provider returns. Its caller may
	// still use the live observation unless a newer claim superseded it.
	if err := first.ExpireDNS(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.CompareZones(ctx, s, map[string]db.InventoryIdentity{"one": {}}, abandoned.ID, nil); err != nil {
		t.Errorf("expiry prevented the owner's unshared live read: %v", err)
	}
	abandoned.ExpiresAt = 0
	abandoned.Nonce, abandoned.Ciphertext = []byte{1}, []byte{2}
	if err := first.PublishZoneRead(ctx, abandoned, uuid.Nil, 0); !errors.Is(err, db.ErrZoneReadBusy) {
		t.Fatalf("shared a slow result after expiry: %v", err)
	}
	recovered := claim(peer, false)
	if recovered.ID == abandoned.ID {
		t.Fatal("joined an abandoned read past its publication window")
	}
	publish(first, abandoned, false)
	if row := claim(first, false); row.ID != recovered.ID || row.Nonce != nil || row.Ciphertext != nil {
		t.Fatal("joined a fill before its owner checked live inventory")
	}
	publish(peer, recovered, true)
	if row := claim(first, false); row.ID != recovered.ID || len(row.Nonce) == 0 || len(row.Ciphertext) == 0 {
		t.Fatal("replacement unavailable to the first origin")
	}
	if row, err := first.FindZoneRead(ctx, s.ID, "one", "other build"); err != nil || row.ID != uuid.Nil {
		t.Fatal("crossed a connector revision")
	}
	live := claim(first, true)
	if err := peer.CheckZoneRead(ctx, recovered); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("refresh did not supersede a prior hit: %v", err)
	}
	if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "previous"}); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("outdated waiter displaced a live refresh: %v", err)
	}
	if row := claim(peer, false); row.ID != live.ID || row.Ciphertext != nil {
		t.Fatal("a refresh exposed its contents before delivery")
	}
	if err := peer.CompareZones(ctx, s, map[string]db.InventoryIdentity{"one": {Digest: "stale"}}, recovered.ID, func(db.ObservedServer) (db.ZoneComparison, error) {
		return db.ZoneComparison{Membership: []string{"one"}}, nil
	}); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("retired owner affected a newer live read: %v", err)
	}
	if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: alias.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build", Refreshing: true}); !errors.Is(err, db.ErrZoneReadBusy) {
		t.Fatalf("alias displaced a refresh before delivery: %v", err)
	}
	publish(first, live, true)
	id := startDNSEvent(t, first, alias, "zone.notify")
	withDispatch(t, first, alias, id, db.MaintenanceDispatch, "one", func(locked context.Context, x db.DNSDispatch) error {
		if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build"}); !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("did not defer browsing during alias maintenance: %v", err)
		}
		states, err := peer.InventoryRevisions(ctx, []uuid.UUID{s.ID})
		if err != nil || states[s.ID].Suppressed || states[s.ID].Revision != 1 {
			t.Fatalf("maintenance interrupted inventory: %v, %v", states, err)
		}
		_, err = first.FinishDNSDispatch(locked, x, false, "", func(context.Context) error { return nil })
		return err
	})
	unrelated := claim(first, false)
	id = startDNSEvent(t, first, alias, "rrset.replace")
	withDispatch(t, first, alias, id, db.CountDispatch, "two", func(locked context.Context, x db.DNSDispatch) error {
		publish(peer, unrelated, true)
		if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "two", ID: uuid.New(), Revision: "build"}); !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("allowed a fill during a record edit on an alias: %v", err)
		}
		_, err := first.FinishDNSDispatch(locked, x, false, "", func(context.Context) error { return nil })
		return err
	})
	if err := peer.CheckZoneRead(ctx, unrelated); err != nil {
		t.Fatalf("unrelated fill did not survive record edit: %v", err)
	}
	fresh := claim(first, true)
	id = startDNSEvent(t, first, alias, "zone.update")
	withDispatch(t, first, alias, id, db.MembershipDispatch, "one", func(_ context.Context, x db.DNSDispatch) error {
		publish(peer, fresh, false)
		if _, err := peer.ClaimZoneRead(ctx, db.ZoneRead{ServerID: s.ID, ZoneKey: "one", ID: uuid.New(), Revision: "build"}); !errors.Is(err, db.ErrDispatchBusy) {
			t.Fatalf("did not defer browsing during an interrupted alias write: %v", err)
		}
		return nil
	})
}

func TestIndependentZoneFills(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	first, peer := dbtest.Open(t, url, 4), dbtest.Open(t, url, 4)
	s := registerForWork(t, first, "fixture", uuid.NewString())
	alias := registerForWork(t, first, s.ProviderID, s.TargetKey)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Keep one claim uncommitted. A peer must still be able to reserve
	// and publish a zone in another cache partition on the same server.
	tx, err := first.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	one := db.ZoneRead{ServerID: s.ID, ID: uuid.New(), ZoneKey: "one", Revision: "build", Refreshing: true}
	if row, err := first.ClaimZoneRead(db.WithTransaction(ctx, tx), one); err != nil || row.ID != one.ID {
		t.Fatalf("first claim: %v, %v", row.ID, err)
	}
	two := db.ZoneRead{ServerID: s.ID, ID: uuid.New(), ZoneKey: "two", Revision: "build"}
	row, err := peer.ClaimZoneRead(ctx, two)
	if err != nil || row.ID != two.ID {
		t.Fatalf("independent claim: %v, %v", row.ID, err)
	}
	row.Nonce, row.Ciphertext = []byte{1}, []byte{2}
	if err := peer.PublishZoneRead(ctx, row, uuid.Nil, 0); err != nil {
		t.Fatalf("independent publication: %v", err)
	}
	// "fourteen" shares a capacity partition with "one". Editing it through
	// an alias neither allocates cache space nor conflicts with either fill.
	id := startDNSEvent(t, peer, alias, "rrset.replace")
	withDispatch(t, peer, alias, id, db.CountDispatch, "fourteen", func(locked context.Context, x db.DNSDispatch) error {
		_, err := peer.FinishDNSDispatch(locked, x, false, "", func(context.Context) error { return nil })
		return err
	})
	if err := peer.CheckZoneRead(ctx, row); err != nil {
		t.Fatalf("unrelated edit displaced the fill: %v", err)
	}

	// A forced refresh through another registration of the first target
	// must see the first reservation, even if it started before commit.
	assertBlockedClaim(t, ctx, peer, tx, db.ZoneRead{ServerID: alias.ID, ID: uuid.New(), ZoneKey: one.ZoneKey, Revision: "build", Refreshing: true})
}

func assertBlockedClaim(t *testing.T, ctx context.Context, peer *db.Pool, tx *db.Transaction, req db.ZoneRead) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := peer.ClaimZoneRead(ctx, req)
		done <- err
	}()
	if err := waitForBlockedPeer(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, db.ErrZoneReadBusy) {
		t.Fatalf("expected busy after peer committed its reservation: %v", err)
	}
}

func TestZoneReadCapacity(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	p := dbtest.Open(t, url, 4)
	s := registerForWork(t, p, "fixture", uuid.NewString())
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	// Fill one partition to both limits. Reserving one row and then
	// publishing twice the average size each require a separate eviction.
	n, err := p.Exec(ctx, `INSERT INTO zone_cache(server_id,zone_key,id,revision,refreshing,expires_at,ciphertext)
		SELECT ?, 'k'||i, gen_random_uuid(), 'build', false, stamp+10000000, repeat('x',65536)::bytea
		FROM generate_series(1,4000) i, (SELECT (extract(epoch FROM statement_timestamp())*1000000)::bigint stamp) t
		WHERE (hashtext('k'||i)&7)=(hashtext('one')&7) LIMIT 128`, s.ID)
	if err != nil || n != 128 {
		t.Fatalf("seeded %d rows: %v", n, err)
	}
	req := db.ZoneRead{ID: uuid.New(), ServerID: s.ID, ZoneKey: "one", Revision: "build"}
	row, err := p.ClaimZoneRead(ctx, req)
	if err != nil || row.ID != req.ID {
		t.Fatalf("lost reservation at capacity: %v, %v", row.ID, err)
	}
	checkUsage := func(wantCount, wantBytes int) {
		t.Helper()
		var count, size int
		if err := p.QueryRow(ctx, "SELECT count(*),sum(length(ciphertext)) FROM zone_cache WHERE server_id=?", s.ID).Scan(&count, &size); err != nil || count != wantCount || size != wantBytes {
			t.Fatalf("retained %d rows, %d bytes: %v", count, size, err)
		}
	}
	checkUsage(128, 127*65536)
	row.Ciphertext, row.Nonce = make([]byte, 128<<10), []byte{1}
	if err := p.PublishZoneRead(ctx, row, uuid.Nil, 0); err != nil {
		t.Fatalf("publication at capacity: %v", err)
	}
	checkUsage(127, 8<<20)
	// All eviction candidates are locked by a concurrent transaction.
	held, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if _, err := held.Exec(ctx, "UPDATE zone_cache SET revision=revision WHERE server_id=?", s.ID); err != nil {
		t.Fatal(err)
	}
	// Independent zones in the same partition cannot both take the last slot.
	req.ServerID, req.ID = registerForWork(t, p, "fixture", uuid.NewString()).ID, uuid.New()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	last, err := p.ClaimZoneRead(db.WithTransaction(ctx, tx), req)
	if err != nil || last.ID != req.ID {
		t.Fatalf("last reservation: %v, %v", last.ID, err)
	}
	assertBlockedClaim(t, ctx, p, tx, db.ZoneRead{ID: uuid.New(), ServerID: req.ServerID, ZoneKey: "fourteen", Revision: "build"})
	last.Nonce, last.Ciphertext = []byte{1}, []byte{2}
	if err := p.PublishZoneRead(ctx, last, uuid.Nil, 0); !errors.Is(err, db.ErrZoneReadBusy) {
		t.Fatalf("publication displaced a locked read: %v", err)
	}
	if err := held.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.PublishZoneRead(ctx, last, uuid.Nil, 0); err != nil {
		t.Fatalf("reservation lost after rollback: %v", err)
	}
}
