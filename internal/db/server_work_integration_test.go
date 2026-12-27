//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestServerWorkRejectsLateAndDuplicateCompletions(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	record := registerForWork(t, pool, "work-race", "alias")
	var jobs int64
	reserve := func() {
		t.Helper()
		err := pool.ReserveServerWork(ctx, db.InventoryWork, record.ProviderID, func(ctx context.Context, id uuid.UUID, previous int64) (int64, error) {
			if id != record.ID || previous != 0 {
				t.Fatal("unexpected registration or reservation")
			}
			jobs++
			return jobs, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	claim := func(id int64, want bool) db.ServerAttempt {
		t.Helper()
		attempt, ok, err := pool.ClaimServerWork(ctx, record.ID, db.InventoryWork, id)
		if err != nil || ok != want {
			t.Fatalf("claim %d = %v, want %v: %v", id, ok, want, err)
		}
		if ok && (attempt.StartedAt <= 0 || attempt.Revision <= 0) {
			t.Fatalf("missing attempt identity: %+v", attempt)
		}
		return attempt
	}
	reserve()
	reserve()
	if jobs != 1 {
		t.Fatalf("duplicate sweeps scheduled %d jobs", jobs)
	}
	first := claim(1, true)
	claim(1, false)
	if ok, err := pool.RenewServerWork(ctx, first); err != nil || !ok {
		t.Fatalf("renew: %v %v", ok, err)
	}
	_, err := pool.Exec(ctx, "UPDATE server_work SET lease_until = 1 WHERE server_id = ? AND kind = 'inventory'", record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := pool.RenewServerWork(ctx, first); err != nil || ok {
		t.Fatalf("renewed expired worker: %v %v", ok, err)
	}
	if err := pool.CompleteServerWork(ctx, first, time.Minute, true, nil); err != nil {
		t.Fatal(err)
	}
	reserve()
	claim(1, false)
	second := claim(2, true)
	if err := pool.DeferServerWork(ctx, first, time.Minute); err != nil {
		t.Fatal(err)
	}
	if second.Failures != 0 {
		t.Fatal("expired worker recorded a failure")
	}
	if first.Revision != second.Revision {
		t.Fatal("attempt replacement invalidated a valid revision")
	}
	var publications []int64
	for _, a := range []db.ServerAttempt{first, second, second} {
		if err := pool.CompleteServerWork(ctx, a, 5*time.Minute, false, func(ctx context.Context) error {
			publications = append(publications, a.JobID)
			return pool.SaveInventoryCounts(ctx, inventoryReport(a))
		}); err != nil {
			t.Fatal(err)
		}
	}
	reserve()
	if len(publications) != 1 || publications[0] != 2 || jobs != 2 {
		t.Fatalf("jobs=%d, publications=%v", jobs, publications)
	}

	if err := pool.RequestZoneRefresh(ctx, record.EnvironmentID, []uuid.UUID{record.ID}); err != nil {
		t.Fatal(err)
	}
	reserve()
	third := claim(3, true)
	if err := pool.DeferServerWork(ctx, third, time.Minute); err != nil {
		t.Fatal(err)
	}
	reserve()
	if jobs != 3 {
		t.Fatal("deferred inventory was rescheduled during cooldown")
	}
	reports, err := pool.ReadServerReports(ctx, record.EnvironmentID, []uuid.UUID{record.ID})
	if err != nil || len(reports) != 1 || reports[0].JobID != second.JobID {
		t.Fatalf("lost prior observation during cooldown: %v", err)
	}
	n, err := pool.Exec(ctx, `UPDATE server_work SET retry_at = 1
		WHERE server_id = ? AND kind = 'inventory' AND retry_at >= ? AND requested > 0
		  AND NOT running AND job_id = 0 AND lease_until = 0`, record.ID, third.StartedAt+time.Minute.Microseconds())
	if err != nil || n != 1 {
		t.Fatalf("deferral lost its retry floor, demand or released state: %v", err)
	}
	reserve()
	claim(4, true)
}

func TestServerWorkMutationSupersedesOnlyMatchingAliases(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	var attempts []db.ServerAttempt
	start := func(provider, target string) db.ServerRecord {
		t.Helper()
		row := registerForWork(t, pool, provider, target)
		attempts = append(attempts, dbtest.ClaimInventory(t, pool, row, int64(len(attempts)+1)))
		return row
	}
	first := start("work-target", "shared")
	alias := start(first.ProviderID, "shared")
	other := start(first.ProviderID, "different")
	separate := start("other-connector", "shared")
	id := startDNSEvent(t, pool, first, "zone.update")
	withDispatch(t, pool, first, id, db.MembershipDispatch, "one", func(ctx context.Context, x db.DNSDispatch) error {
		_, err := pool.FinishDNSDispatch(ctx, x, false, "", func(ctx context.Context) error {
			_, err := pool.FinalizeAuditEvent(ctx, id, db.AuditEventFinalization{Status: "succeeded", CompletedAt: time.Now().UTC()})
			return err
		})
		return err
	})
	published := map[uuid.UUID]bool{}
	for _, attempt := range attempts {
		if err := pool.CompleteServerWork(ctx, attempt, 5*time.Minute, false, func(context.Context) error {
			published[attempt.ServerID] = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := pool.CompleteServerWork(ctx, attempt, time.Minute, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	if published[first.ID] || published[alias.ID] || !published[other.ID] || !published[separate.ID] {
		t.Fatalf("wrong publications after a mutation: %v", published)
	}
	if rows, err := pool.ReadInventory(ctx, first.EnvironmentID, nil, 0); err != nil || len(rows.Servers) != 1 || rows.Servers[0].Failures != 0 {
		t.Fatal("superseded worker recorded a failure")
	}
}

func TestServerWorkReportVisibility(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, pool, "work-reports", "registered")
	check := func(targets db.EnvironmentTargets, count int, jobID int64) db.InventoryRows {
		t.Helper()
		view, err := pool.ReadInventory(ctx, row.EnvironmentID, targets, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Environments) != 1 || len(view.Servers) != count {
			t.Fatalf("read returned %d servers and %d environments", len(view.Servers), len(view.Environments))
		}
		ids := targets.ServerIDs()
		if ids == nil {
			ids = []uuid.UUID{row.ID}
		}
		reports, err := pool.ReadServerReports(ctx, row.EnvironmentID, ids)
		if err != nil || (jobID == 0 && len(reports) != 0) || (jobID > 0 && (len(reports) != 1 || reports[0].JobID != jobID)) {
			t.Fatalf("zone lookup returned %d reports, want job %d, error %v", len(reports), jobID, err)
		}
		if count > 0 {
			s := view.Servers[0]
			if s.ID != row.ID || s.JobID != jobID || s.Name != row.Name || s.Settings != nil || s.EncryptedSecrets != nil {
				t.Fatalf("unexpected report for %s (job %d)", s.ID, s.JobID)
			}
			if jobID > 0 && (s.CompletedAt < s.ObservedAt || s.ObservedAt <= 0 || s.Revision != 1 || len(s.Ciphertext) == 0) {
				t.Fatal("missing report metadata")
			}
		}
		return view
	}
	check(nil, 1, 0)
	a := dbtest.ClaimInventory(t, pool, row, 17)
	report := inventoryReport(a)
	if err := pool.CompleteServerWork(ctx, a, 5*time.Minute, false, func(ctx context.Context) error {
		return pool.SaveInventoryCounts(ctx, report)
	}); err != nil {
		t.Fatal(err)
	}
	check(db.EnvironmentTargets{}, 0, 0)
	check(db.EnvironmentTargets{db.ServerParent(uuid.New()): nil}, 0, 0)
	before := check(db.EnvironmentTargets{db.ServerParent(row.ID): nil}, 1, 17)
	for _, known := range []byte{2, 1} {
		metrics, err := pool.ReadInventory(ctx, uuid.Nil, nil, 0, []byte{known})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range metrics.Servers {
			if s.ID == row.ID {
				found = s.JobID == 17 && (len(s.Ciphertext) == 0) == (known == 1)
			}
		}
		if !found {
			t.Fatalf("unexpected publication payload for known nonce %d", known)
		}
	}
	if now, stale, err := pool.CurrentSamples(ctx, before.Servers[0]); err != nil || len(stale) != 0 || now.Before(before.Now) {
		t.Fatal("current report incorrectly rejected")
	}
	sweep := func(ctx context.Context, want int) {
		t.Helper()
		reservations := 0
		err := pool.ReserveServerWork(ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
			reservations++
			return 18, nil
		})
		if err != nil || reservations != want {
			t.Fatalf("explicit refresh reservations = %d, want %d: %v", reservations, want, err)
		}
	}
	// Check rollback while there is no other listing demand to mask a leak.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	grant := db.WithTransaction(ctx, tx)
	if err := pool.RequestZoneRefresh(grant, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil {
		t.Fatal(err)
	}
	sweep(grant, 1)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if check(nil, 1, 17).Servers[0].RefreshPending {
		t.Fatal("rolled back grant refresh requested a listing")
	}
	// An explicit refresh may arrive while a record edit is
	// in flight. The pending listing survives even a rejection.
	rejected := startDNSEvent(t, pool, row, "rrset.replace")
	withDispatch(t, pool, row, rejected, db.CountDispatch, "edited", func(locked context.Context, x db.DNSDispatch) error {
		sweep(ctx, 0)
		if err := pool.RequestZoneRefresh(ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil {
			return err
		}
		sweep(ctx, 1)
		_, err := pool.FinishDNSDispatch(locked, x, false, "", func(context.Context) error { return nil })
		return err
	})
	sweep(ctx, 0)
	if live, err := pool.ReadServerReports(ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil || len(live) != 1 || live[0].Marks["edited"].Revision == 0 {
		t.Fatal("a rejected record dispatch restored old counts")
	}
	if _, stale, err := pool.CurrentSamples(ctx, before.Servers[0]); err != nil || !stale["edited"] {
		t.Fatal("late edit was missing after decoding the report")
	}
	pending := check(nil, 1, 17).Servers[0]
	if !pending.CountsPending() || !pending.RefreshPending {
		t.Fatal("edit or manual refresh was lost while awaiting inventory")
	}
	if err := pool.RequestZoneRefresh(ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil {
		t.Fatal(err)
	}
	if now, stale, err := pool.CurrentSamples(ctx, pending); err != nil || now.IsZero() || !stale["edited"] {
		t.Fatal("a grant hint invalidated the entire catalog")
	}
}

func TestServerWorkDoesNotQueueTheEntireBacklog(t *testing.T) {
	ctx := t.Context()
	url, engine := db.TestDatabase(t)
	p := dbtest.Open(t, url, 4)
	first := registerForWork(t, p, "backlog", uuid.NewString())
	setup, err := p.BeginLocked(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = setup.Rollback(ctx) }()
	for range 128 {
		record := first
		record.ID, record.Name, record.TargetKey = uuid.New(), uuid.NewString(), uuid.NewString()
		if _, err := p.CreateServer(db.WithTransaction(ctx, setup), record); err != nil {
			t.Fatal(err)
		}
	}
	if err := setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = p.Exec(ctx, "DELETE FROM servers WHERE environment_id = ?", first.EnvironmentID) }()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	work := db.WithTransaction(ctx, tx)
	var queued []uuid.UUID
	reserve := func(ctx context.Context) {
		t.Helper()
		err := p.ReserveServerWork(ctx, db.InventoryWork, first.ProviderID, func(_ context.Context, id uuid.UUID, previous int64) (int64, error) {
			if previous > 0 {
				return previous, nil
			}
			queued = append(queued, id)
			return int64(len(queued)), nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	reserve(work)
	if engine == connection.PostgreSQL {
		reserve(ctx) // Separate connection while the first sweep is uncommitted.
	}
	if _, err := tx.Exec(ctx, "UPDATE server_work SET lease_until = 1, due_at = 1 WHERE job_id > 0 AND kind = 'inventory' AND server_id IN (SELECT id FROM servers WHERE environment_id = ?)", first.EnvironmentID); err != nil {
		t.Fatal(err)
	}
	reserve(work) // Waiting jobs have expired, and a new registration is due earlier.
	if len(queued) != 128 {
		t.Fatalf("reservation backlog grew to %d", len(queued))
	}
	if _, ok, err := p.ClaimServerWork(work, queued[0], db.InventoryWork, 1); err != nil || !ok {
		t.Fatalf("claim: %v", err)
	}
	if _, err := tx.Exec(ctx, "UPDATE server_work SET lease_until = 1 WHERE server_id = ? AND kind = 'inventory'", queued[0]); err != nil {
		t.Fatal(err)
	}
	reserve(work)
	if len(queued) != 129 || queued[128] != queued[0] {
		t.Fatal("full queue failed to replace a dead runner")
	}
	attempt, ok, err := p.ClaimServerWork(work, queued[0], db.InventoryWork, 129)
	if err != nil || !ok {
		t.Fatalf("claim: %v", err)
	}
	if err := p.CompleteServerWork(work, attempt, time.Minute, true, nil); err != nil {
		t.Fatal(err)
	}
	reserve(work)
	if len(queued) != 130 || queued[129] == queued[0] {
		t.Fatal("a completed reservation did not admit another server")
	}
}

func TestListingPublicationFencesLateDetailAndLiveContradictions(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, p, uuid.NewString(), uuid.NewString())
	read := func() db.ObservedServer {
		t.Helper()
		rows, err := p.ReadInventory(ctx, row.EnvironmentID, nil, 0)
		if err != nil || len(rows.Servers) != 1 {
			t.Fatalf("inventory: %v", err)
		}
		return rows.Servers[0]
	}
	request := func() {
		t.Helper()
		if err := p.RequestZoneRefresh(ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil {
			t.Fatal(err)
		}
	}
	first := dbtest.ClaimInventory(t, p, row, 119)
	prior := inventoryReport(first)
	prior.Nonce = []byte{9}
	if ok, err := p.SaveListing(ctx, first, nil, &prior, nil); err != nil || !ok {
		t.Fatalf("initial listing: %v", err)
	}
	if err := p.CompleteServerWork(ctx, first, 0, false, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	request()
	a := dbtest.ClaimInventory(t, p, row, 120)
	request()
	catalog := inventoryReport(a)
	catalog.Ciphertext = []byte("listing")
	counted := catalog
	counted.Ciphertext = []byte("counted")
	counted.Nonce = []byte{2}
	// The listing and then its counts both overtake the live read. The
	// observed serial disagrees with the new listing, not the old one.
	if err := p.CompareZones(ctx, row, map[string]db.InventoryIdentity{"red": {Digest: "equal", Apex: "red-apex"}}, uuid.Nil, func(current db.ObservedServer) (db.ZoneComparison, error) {
		if current.JobID == first.JobID {
			if ok, err := p.SaveListing(ctx, a, prior.Nonce, &catalog, nil); err != nil || !ok {
				t.Fatalf("listing: %v", err)
			}
			if result := read(); string(result.Ciphertext) != "listing" || !result.RefreshPending {
				t.Fatal("checkpoint unavailable or swallowed a later refresh")
			}
			if yield, err := p.YieldInventory(ctx, row.ProviderID, a); err != nil || !yield {
				t.Fatalf("newer explicit demand did not supersede detail: %v", err)
			}
			return db.ZoneComparison{}, nil
		}
		a.Checkpoint = catalog.Nonce
		if err := p.CompleteServerWork(ctx, a, 5*time.Minute, false, func(ctx context.Context) error { return p.SaveInventoryCounts(ctx, counted) }); err != nil {
			return db.ZoneComparison{}, err
		}
		if now, _, err := p.CurrentSamples(ctx, current); err != nil || !now.IsZero() {
			t.Fatalf("superseded samples still attached: %v %v", now, err)
		}
		return db.ZoneComparison{Counts: []string{"red"}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if mark := read().Marks["red"]; mark.Revision == 0 || mark.Withdrawn {
		t.Fatal("serial change did not invalidate just the new counts")
	}
	if err := p.DiscardReport(ctx, catalog); err != nil {
		t.Fatal(err)
	}
	if result := read(); string(result.Ciphertext) != "counted" || !result.RefreshPending {
		t.Fatal("late repair discarded detail or completion lost a newer request")
	}
	a = dbtest.ClaimInventory(t, p, row, 121)
	// A fresh exact read agrees with the current publication. The older
	// walk had already sampled a different source before that read.
	if err := p.CompareZones(ctx, row, map[string]db.InventoryIdentity{"red": {Digest: "fresh"}}, uuid.Nil, func(db.ObservedServer) (db.ZoneComparison, error) { return db.ZoneComparison{}, nil }); err != nil {
		t.Fatal(err)
	}
	catalog.JobID = a.JobID
	if ok, err := p.SaveListing(ctx, a, counted.Nonce, &catalog, map[string]db.InventoryIdentity{"red": {Digest: "stale", Apex: "rival"}}); err != nil || ok {
		t.Fatalf("stale listing accepted: %t %v", ok, err)
	}
	// Both a rejected listing and a disputed detail defer this walk.
	allowRetry := func() {
		t.Helper()
		n, err := p.Exec(ctx, "UPDATE server_work SET due_at = 0, retry_at = 0 WHERE server_id = ? AND kind = 'inventory' AND retry_at > 0 AND requested > 0", row.ID)
		if err != nil || n != 1 {
			t.Fatalf("rejected walk lost its cooldown or listing demand: %v", err)
		}
	}
	allowRetry()
	request()
	a = dbtest.ClaimInventory(t, p, row, 122)
	event := startDNSEvent(t, p, row, "record.update")
	withDispatch(t, p, row, event, db.CountDispatch, "red", func(ctx context.Context, x db.DNSDispatch) error {
		_, err := p.FinishDNSDispatch(ctx, x, false, "", func(context.Context) error { return nil })
		return err
	})
	result := read()
	if string(result.Ciphertext) != "counted" || !result.Marks["rival"].Adding || !result.Marks["red"].Withdrawn || result.Marks["red"].Revision <= result.Marks["rival"].Revision {
		t.Fatal("late publication or count-only edit restored a contradicted match")
	}
	catalog.JobID, catalog.Nonce = a.JobID, []byte{3}
	if ok, err := p.SaveListing(ctx, a, counted.Nonce, &catalog, nil); err != nil || !ok {
		t.Fatalf("replacement checkpoint: %v", err)
	}
	a.Checkpoint = counted.Nonce
	if err := p.WithdrawCheckpointZone(ctx, a, "red", "", false); err != nil {
		t.Fatalf("obsolete detail disputed the replacement: %v", err)
	}
	if marks := read().Marks; len(marks) != 1 || marks["red"].Withdrawn || marks["red"].Revision <= a.Revision {
		t.Fatal("listing failed to consume the old withdrawal or lost a concurrent edit")
	}
	a.Checkpoint = catalog.Nonce
	if err := p.WithdrawCheckpointZone(ctx, a, "red", "", false); err != nil {
		t.Fatal(err)
	}
	if got := read(); !got.Marks["red"].Withdrawn || string(got.Ciphertext) != "listing" {
		t.Fatal("missing zone did not withdraw just its own evidence")
	}
	request()
	allowRetry()
	a = dbtest.ClaimInventory(t, p, row, 123)
	if err := p.CompareZones(ctx, row, map[string]db.InventoryIdentity{"blue": {Digest: "blue"}}, uuid.Nil, func(db.ObservedServer) (db.ZoneComparison, error) { return db.ZoneComparison{}, nil }); err != nil {
		t.Fatal(err)
	}
	if err := p.CompleteServerWork(ctx, a, time.Minute, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.ExpireReports(ctx); err != nil || !read().Marks["red"].Withdrawn {
		t.Fatalf("lost withdrawal on failed listing: %v", err)
	}
	if err := p.DiscardReport(ctx, catalog); err != nil {
		t.Fatal(err)
	}
	if err := p.ExpireReports(ctx); err != nil {
		t.Fatal(err)
	}
	var retained int
	if err := p.QueryRow(ctx, "SELECT (SELECT COUNT(*) FROM inventory_marks WHERE server_id = ?) + (SELECT COUNT(*) FROM inventory_checks WHERE server_id = ?)", row.ID, row.ID).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("retained %d abandoned inventory facts: %v", retained, err)
	}
}

func TestInventoryComparisonOverflowAbandonsTheContestedWalk(t *testing.T) {
	ctx := t.Context()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, p, uuid.NewString(), uuid.NewString())
	if _, err := p.Exec(ctx, "UPDATE server_work SET due_at = ? WHERE server_id=? AND kind='inventory'", time.Now().Add(time.Hour).UnixMicro(), row.ID); err != nil {
		t.Fatal(err)
	}
	const job = 301
	a := dbtest.ClaimInventory(t, p, row, job)
	if _, err := p.Exec(ctx, `WITH RECURSIVE keys(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM keys WHERE n < 8192)
		INSERT INTO inventory_checks(server_id,zone_key,job_id,identity_digest)
		SELECT ?, CAST(n AS TEXT), ?, '' FROM keys`, row.ID, job); err != nil {
		t.Fatal(err)
	}
	if err := p.CompareZones(ctx, row, map[string]db.InventoryIdentity{"overflow": {}}, uuid.Nil, func(db.ObservedServer) (db.ZoneComparison, error) { return db.ZoneComparison{}, nil }); err != nil {
		t.Fatal(err)
	}
	if owned, err := p.RenewServerWork(ctx, a); err != nil || owned {
		t.Fatalf("abandoned comparisons left the old claim active: %v", err)
	}
	var retained int
	if err := p.QueryRow(ctx, "SELECT COUNT(*) FROM inventory_checks WHERE server_id = ?", row.ID).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("retained %d comparisons on overflow: %v", retained, err)
	}
	if retry := dbtest.ClaimInventory(t, p, row, job+1); !retry.ListingOnly {
		t.Fatal("overflow should relist without advancing periodic detail")
	}
}

func TestListingRetiresOnlyContradictedDetailAcrossAliases(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	p := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, p, uuid.NewString(), uuid.NewString())
	a := dbtest.ClaimInventory(t, p, row, 400)
	alias := registerForWork(t, p, row.ProviderID, row.TargetKey)
	claim := func(server uuid.UUID, key string, complete bool) db.ZoneRead {
		t.Helper()
		read, err := p.ClaimZoneRead(ctx, db.ZoneRead{ServerID: server, ID: uuid.New(), ZoneKey: key, Revision: "test"})
		if err != nil || read.ID == uuid.Nil {
			t.Fatalf("claim %s: %v", key, err)
		}
		read.Nonce, read.Ciphertext = []byte{1}, []byte{2}
		if complete {
			if err := p.PublishZoneRead(ctx, read, uuid.Nil, 0); err != nil {
				t.Fatalf("publish %s: %v", key, err)
			}
		}
		return read
	}
	cold := claim(alias.ID, "missing", true)
	report := inventoryReport(a)
	if ok, err := p.SaveListing(ctx, a, nil, &report, nil); err != nil || !ok {
		t.Fatalf("first listing: %v", err)
	}
	if err := p.CheckZoneRead(ctx, cold); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("detail survived omission from first listing: %v", err)
	}
	completed := claim(row.ID, "red", true)
	pending := claim(alias.ID, "red", false)
	stable := claim(alias.ID, "blue", true)
	prior := report.Nonce
	report.Nonce = []byte{3}
	if ok, err := p.SaveListing(ctx, a, prior, &report, map[string]db.InventoryIdentity{"red": {Digest: "new", Changed: true}, "blue": {Digest: "same"}}); err != nil || !ok {
		t.Fatalf("listing: %v", err)
	}
	if err := p.CheckZoneRead(ctx, completed); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("stale hit survived changed listing: %v", err)
	}
	if err := p.PublishZoneRead(ctx, pending, uuid.Nil, 0); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("stale fill survived changed listing: %v", err)
	}
	if err := p.CheckZoneRead(ctx, stable); err != nil {
		t.Fatalf("unrelated read invalidated: %v", err)
	}
	// A complete listing that cannot fit may only withdraw its own
	// predecessor. Apply the same invalidation to live alias reads.
	changes := map[string]db.InventoryIdentity{"blue": {Changed: true}}
	if _, err := p.SaveListing(ctx, a, prior, nil, changes); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckZoneRead(ctx, stable); err != nil {
		t.Fatalf("late capacity failure retired newer detail: %v", err)
	}
	if _, err := p.SaveListing(ctx, a, report.Nonce, nil, changes); err != nil {
		t.Fatal(err)
	}
	if visible, err := p.ReadServerReports(ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil || len(visible) != 0 {
		t.Fatalf("size limit left obsolete coverage: %v", err)
	}
	if err := p.CheckZoneRead(ctx, stable); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("size limit left stale alias detail: %v", err)
	}
}
