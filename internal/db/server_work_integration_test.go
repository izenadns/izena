//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
)

func registerForWork(t *testing.T, pool *db.Pool, provider, target string) db.ServerRecord {
	t.Helper()
	now := time.Now().UTC()
	env, err := pool.CreateEnvironment(t.Context(), db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.WithoutCancel(t.Context()), env.ID) })
	row, err := pool.CreateServer(t.Context(), db.ServerRecord{ID: uuid.New(), EnvironmentID: env.ID, ProviderID: provider, TargetKey: target, Name: "main", CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(t.Context()), env.ID, row.ID) })
	return row
}

func TestServerWorkFollowsRegistration(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	record := registerForWork(t, pool, "work-test", "alias")
	if err := pool.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM server_work WHERE server_id = ? AND kind IN ('health', 'inventory')", record.ID).Scan(&count); err != nil || count != want {
			t.Fatalf("work for registration = %d, want %d, err=%v", count, want, err)
		}
	}
	check(2)
	if err := pool.DeleteServer(ctx, record.EnvironmentID, record.ID); err != nil {
		t.Fatal(err)
	}
	check(0)
}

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
		if ok && (attempt.JobID != id || attempt.ServerID != record.ID || attempt.StartedAt <= 0 || attempt.Generation <= 0) {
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
	if first.Generation != second.Generation {
		t.Fatal("attempt replacement invalidated a valid generation")
	}
	var publications []int64
	for _, a := range []db.ServerAttempt{first, second, second} {
		if err := pool.CompleteServerWork(ctx, a, 5*time.Minute, false, func(ctx context.Context) error {
			publications = append(publications, a.JobID)
			return pool.SaveServerReport(ctx, db.ServerReport{ServerID: a.ServerID, JobID: a.JobID, Generation: a.Generation, ObservedAt: a.StartedAt,
				CompletedAt: a.StartedAt, Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}})
		}); err != nil {
			t.Fatal(err)
		}
	}
	reserve()
	if len(publications) != 1 || publications[0] != 2 || jobs != 2 {
		t.Fatalf("jobs=%d, publications=%v", jobs, publications)
	}

	if _, err := pool.Exec(ctx, "UPDATE server_work SET due_at = 1, dirty_since = ? WHERE server_id = ? AND kind = 'inventory'", second.StartedAt, record.ID); err != nil {
		t.Fatal(err)
	}
	reserve()
	third := claim(3, true)
	if err := pool.DeferServerWork(ctx, third, time.Minute); err != nil {
		t.Fatal(err)
	}
	var retry, dirty int64
	err = pool.QueryRow(ctx, "SELECT retry_at, dirty_since FROM server_work WHERE server_id = ? AND kind = 'inventory' AND NOT running AND job_id = 0 AND lease_until = 0", record.ID).Scan(&retry, &dirty)
	if err != nil || retry < third.StartedAt+time.Minute.Microseconds() || dirty != second.StartedAt {
		t.Fatalf("deferred claim: retry=%d dirty=%d err=%v", retry, dirty, err)
	}
	reports, err := pool.ReadServerReports(ctx, record.EnvironmentID, []uuid.UUID{record.ID})
	if err != nil || len(reports) != 1 || reports[0].JobID != second.JobID {
		t.Fatalf("lost prior observation during cooldown: %v", err)
	}
	if _, err := pool.Exec(ctx, "UPDATE server_work SET retry_at = 1 WHERE server_id = ? AND kind = 'inventory'", record.ID); err != nil {
		t.Fatal(err)
	}
	reserve()
	claim(4, true)
}

func TestServerWorkMutationSupersedesOnlyMatchingAliases(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	first := registerForWork(t, pool, "work-target", "shared")
	alias := registerForWork(t, pool, first.ProviderID, "shared")
	other := registerForWork(t, pool, first.ProviderID, "different")
	separate := registerForWork(t, pool, "other-connector", "shared")
	var jobID int64
	var attempts []db.ServerAttempt
	for _, provider := range []string{first.ProviderID, separate.ProviderID} {
		jobs := map[uuid.UUID]int64{}
		if err := pool.ReserveServerWork(ctx, db.InventoryWork, provider, func(_ context.Context, id uuid.UUID, _ int64) (int64, error) {
			jobID++
			jobs[id] = jobID
			return jobID, nil
		}); err != nil {
			t.Fatal(err)
		}
		for id, job := range jobs {
			attempt, claimed, err := pool.ClaimServerWork(ctx, id, db.InventoryWork, job)
			if err != nil || !claimed {
				t.Fatalf("claim: %v, %v", claimed, err)
			}
			attempts = append(attempts, attempt)
		}
	}
	id := startDNSAudit(t, pool, first, "zone.update")
	withDNSMutation(t, pool, first, id, db.InventoryDispatch, func(ctx context.Context) error {
		return pool.FinishDNSDispatch(ctx, id, db.DispatchApplied, func(ctx context.Context) error {
			_, err := pool.FinalizeAuditEvent(ctx, id, db.AuditEventFinalization{Status: "succeeded", CompletedAt: time.Now().UTC()})
			return err
		})
	})
	published := map[uuid.UUID]bool{}
	for _, attempt := range attempts {
		if err := pool.CompleteServerWork(ctx, attempt, 5*time.Minute, false, func(context.Context) error {
			published[attempt.ServerID] = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if published[first.ID] || published[alias.ID] || !published[other.ID] || !published[separate.ID] {
		t.Fatalf("wrong publications after a mutation: %v", published)
	}
	for _, attempt := range attempts {
		if err := pool.CompleteServerWork(ctx, attempt, time.Minute, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	if rows, err := pool.ReadCensus(ctx, first.EnvironmentID, nil, 0); err != nil || len(rows.Servers) != 1 || rows.Servers[0].Failures != 0 {
		t.Fatal("superseded worker recorded a failure")
	}
}

func TestServerWorkReportVisibility(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	row := registerForWork(t, pool, "work-reports", "registered")
	check := func(serverIDs []uuid.UUID, count int, jobID int64) {
		t.Helper()
		view, err := pool.ReadCensus(ctx, row.EnvironmentID, serverIDs, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Environments) != 1 || view.Now.IsZero() || len(view.Servers) != count {
			t.Fatalf("read returned %d servers and %d environments", len(view.Servers), len(view.Environments))
		}
		ids := serverIDs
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
			if jobID > 0 && (s.CompletedAt < s.ObservedAt || s.ObservedAt <= 0 || s.Generation != 1 || len(s.Ciphertext) == 0) {
				t.Fatalf("missing report metadata")
			}
		}
	}
	check(nil, 1, 0)
	if err := pool.ReserveServerWork(ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
		return 17, nil
	}); err != nil {
		t.Fatal(err)
	}
	a, ok, err := pool.ClaimServerWork(ctx, row.ID, db.InventoryWork, 17)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	completedAt, err := pool.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	report := db.ServerReport{ServerID: a.ServerID, JobID: a.JobID, Generation: a.Generation, ObservedAt: a.StartedAt,
		CompletedAt: completedAt.UnixMicro(), Version: 1, Nonce: []byte{1}, Ciphertext: []byte{3}}
	if err := pool.CompleteServerWork(ctx, a, 5*time.Minute, false, func(ctx context.Context) error {
		return pool.SaveServerReport(ctx, report)
	}); err != nil {
		t.Fatal(err)
	}
	check([]uuid.UUID{}, 0, 0)
	check([]uuid.UUID{uuid.New()}, 0, 0)
	check([]uuid.UUID{row.ID}, 1, 17)
	for _, known := range []int64{16, 17} {
		metrics, err := pool.ReadMetricCensus(ctx, []int64{known})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range metrics.Servers {
			if s.ID == row.ID {
				found = s.JobID == 17 && (len(s.Ciphertext) == 0) == (known == 17)
			}
		}
		if !found {
			t.Fatalf("unexpected publication payload for known job %d", known)
		}
	}
	before, err := pool.ReadCensus(ctx, row.EnvironmentID, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := pool.SupersededReports(ctx, row.EnvironmentID, before.Servers); err != nil || len(changed) != 0 {
		t.Fatal("current report incorrectly rejected")
	}
	// A publisher can first encounter an unlabeled observation while an
	// edit is in flight. Its request must survive rejection of that edit.
	reservations := 0
	sweep := func(want int) {
		t.Helper()
		err := pool.ReserveServerWork(ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
			reservations++
			return 18, nil
		})
		if err != nil || reservations != want {
			t.Fatalf("label refresh reservations = %d, want %d: %v", reservations, want, err)
		}
	}
	rejected := startDNSAudit(t, pool, row, "rrset.replace")
	withScopedDNSMutation(t, pool, row, rejected, db.InventoryDispatch, "edited", func(locked context.Context) error {
		if err := pool.RequestMetricLabels(ctx, row.ID, 17); err != nil {
			return err
		}
		sweep(0)
		return pool.FinishDNSDispatch(locked, rejected, db.DispatchRejected, func(context.Context) error { return nil })
	})
	sweep(1)
	sweep(1)
	check(nil, 1, 17)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := pool.RefreshMissingZone(db.WithTransaction(ctx, tx), row.ID, report.JobID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	check(nil, 1, 17)
	event := startDNSAudit(t, pool, row, "rrset.replace")
	withScopedDNSMutation(t, pool, row, event, db.InventoryDispatch, "edited", func(locked context.Context) error {
		return pool.FinishDNSDispatch(locked, event, db.DispatchApplied, func(context.Context) error { return nil })
	})
	if changed, err := pool.SupersededReports(ctx, row.EnvironmentID, before.Servers); err != nil || !changed[row.ID] {
		t.Fatal("a mutation did not supersede a current report")
	}
	pending, err := pool.ReadCensus(ctx, row.EnvironmentID, nil, 0)
	if err != nil || len(pending.Servers) != 1 || !pending.Servers[0].Pending || pending.Servers[0].JobID != report.JobID {
		t.Fatal("lost the last observation while awaiting inventory")
	}
	if changed, err := pool.SupersededReports(ctx, row.EnvironmentID, pending.Servers); err != nil || len(changed) != 0 {
		t.Fatal("pending observation rejected")
	}
	if live, err := pool.ReadServerReports(ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil || len(live) != 0 {
		t.Fatal("pending observation used for a live zone lookup")
	}
	if err := pool.RefreshMissingZone(ctx, row.ID, report.JobID); err != nil {
		t.Fatal(err)
	}
	if changed, err := pool.SupersededReports(ctx, row.EnvironmentID, pending.Servers); err != nil || !changed[row.ID] {
		t.Fatal("accepted a report invalidated during a read")
	}
	check(nil, 1, 0)
}

func TestPublisherLeaseFencesFormerOwner(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	a, b := uuid.New(), uuid.New()
	first, err := pool.TakePublisherLease(ctx, a, 0)
	if err != nil || first < 1 {
		t.Fatalf("first lease %d %v", first, err)
	}
	defer func() { _ = pool.ReleasePublisherLease(ctx, a, first) }()
	if active, err := pool.MetricLabelsNeeded(ctx); err != nil || !active {
		t.Fatal("a remote worker missed the active publisher")
	}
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
