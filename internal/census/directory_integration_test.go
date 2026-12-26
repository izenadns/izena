//go:build integration

package census

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/server"
)

func directoryFixture(t *testing.T) (*Reports, db.EnvironmentRecord) {
	t.Helper()
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 2)
	now, err := pool.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	env, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.WithoutCancel(ctx), env.ID) })
	reports := testReports(t)
	reports.pool = pool
	return reports, env
}

func TestDirectoryChecksCurrentListenersAndCounts(t *testing.T) {
	ctx := t.Context()
	reports, env := directoryFixture(t)
	pool, now := reports.pool, env.CreatedAt
	actor := authz.User(uuid.New())
	s, err := NewService(reports, pool, fakeAuthorizer{}, fakePathLister{}.ListEnvironmentPaths, pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Environment(ctx, actor, uuid.New()); !errors.Is(err, authz.ErrNotFound) || errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing environment: %v", err)
	}
	if _, err := s.Environment(ctx, actor, env.ID); err != nil {
		t.Fatalf("environment without servers: %v", err)
	}
	a, b := uuid.New(), uuid.New()
	provider := uuid.NewString()
	for _, id := range []uuid.UUID{a, b} {
		row := db.ServerRecord{ID: id, EnvironmentID: env.ID, Name: id.String(), ProviderID: provider, TargetKey: id.String(), CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now, LastTestStatus: new("passed")}
		if id == a {
			row.Members = []db.ServerEndpoint{row.Endpoint(), {ID: uuid.New(), Name: "peer", TargetKey: "peer", LastTestStatus: new("failed")}}
		}
		if _, err := pool.CreateServer(ctx, row); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(ctx), env.ID, id) })
	}
	var job int64 = 100
	collect := func() {
		t.Helper()
		jobs := map[uuid.UUID]int64{}
		if err := pool.ReserveServerWork(ctx, db.InventoryWork, provider, func(_ context.Context, id uuid.UUID, _ int64) (int64, error) {
			job++
			jobs[id] = job
			return job, nil
		}); err != nil {
			t.Fatal(err)
		}
		for id, jobID := range jobs {
			record, err := pool.ServerByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			attempt, ok, err := pool.ClaimServerWork(ctx, id, db.InventoryWork, jobID)
			if err != nil || !ok {
				t.Fatalf("claim catalog: %v", err)
			}
			transfer := &connector.Transfer{Role: connector.RolePrimary, View: "default", Class: "IN", Unique: true}
			count := int64(12)
			if id == b {
				transfer.Role = connector.RoleSecondary
				transfer.Sources = []string{sourceAddress}
				count = 29
			}
			inventory := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{
				ID: "opaque-id", Name: "example.test.", Transfer: transfer,
				Counts: &server.ZoneCounts{RecordsByType: map[string]int64{"A": count}},
			}}}
			checkpoint, err := reports.Checkpoint(ctx, &attempt, record.ConfigurationUpdatedAt, &inventory)
			if err != nil {
				t.Fatal(err)
			}
			if err := reports.Publish(ctx, attempt, inventory, checkpoint); err != nil {
				t.Fatal(err)
			}
		}
	}
	collect()
	before, err := reports.prepare(ctx, env.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = pool.ReplaceTransferListeners(ctx, env.ID, a, []string{sourceAddress}); err != nil {
		t.Fatal(err)
	}
	if current, err := reports.current(ctx, env.ID, nil, 0, before); err != nil || len(current.listeners) != 1 || current.listeners[0].ServerID != a {
		t.Fatalf("lost listener change during decode: %v", err)
	}
	page, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
	if err != nil || !page.Complete || len(page.Rows) != 1 || len(page.Rows[0].Copies) != 2 || page.Rows[0].Copies[0].ServerID != a {
		t.Fatalf("unresolved directory: %+v %v", page, err)
	}
	overview, err := s.Environment(ctx, actor, env.ID)
	if err != nil || overview.ExpiresAt == nil || page.ExpiresAt == nil || overview.ExpiresAt.After(*page.ExpiresAt) || len(overview.Records.ByType) != 1 || overview.Records.ByType[0].Count != 12 || len(overview.Servers) != 2 || overview.Servers[0].Degraded == overview.Servers[1].Degraded {
		t.Fatalf("wrong logical overview: %+v %v", overview, err)
	}
	if err = s.RefreshDirectory(ctx, actor, env.ID); err != nil {
		t.Fatal(err)
	}
	pending, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
	if err != nil || !pending.RefreshPending || pending.Revision != page.Revision {
		t.Fatalf("missing pending refresh %+v %v", pending, err)
	}
	collect()
	recovered, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
	if err != nil || recovered.RefreshPending || recovered.Revision != page.Revision || len(recovered.Rows) != 1 || recovered.Rows[0].Copies[0].Counts == nil {
		t.Fatalf("unchanged directory did not finish refresh %+v %v", recovered, err)
	}
	source, err := pool.ServerByID(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	added := &server.Zone{Zone: connector.Zone{ID: "new", Name: "different.test."}}
	if err := reports.ObserveZone(ctx, source, added.ID, uuid.Nil, added); err != nil {
		t.Fatal(err)
	}
	partial, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
	if err != nil || partial.Complete || len(partial.Rows) != 1 {
		t.Fatalf("unlisted addition hid a stable row or reported a complete catalog: %+v %v", partial, err)
	}
	summary, err := s.Environment(ctx, actor, env.ID)
	if err != nil || summary.Zones.Complete || summary.Records.Complete {
		t.Fatalf("unlisted addition did not withhold totals: %+v %v", summary, err)
	}
	rival := &server.Zone{Zone: connector.Zone{
		ID: "rival", Name: "example.test.",
		Transfer: &connector.Transfer{Role: connector.RolePrimary, View: "default", Class: "IN"},
	}}
	if err := reports.ObserveZone(ctx, source, rival.ID, uuid.Nil, rival); err != nil {
		t.Fatal(err)
	}
	disputed, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
	if err != nil || disputed.Complete || len(disputed.Rows) != 2 || disputed.Rows[0].Unresolved == disputed.Rows[1].Unresolved {
		t.Fatalf("unlisted rival did not suspend the transfer match: %+v %v", disputed, err)
	}
}

func singleServerDirectory(t *testing.T, status string) (*Reports, db.EnvironmentRecord, db.ServerRecord) {
	t.Helper()
	ctx := t.Context()
	reports, env := directoryFixture(t)
	pool, now := reports.pool, env.CreatedAt
	row, err := pool.CreateServer(ctx, db.ServerRecord{ID: uuid.New(), EnvironmentID: env.ID, Name: "inventory", ProviderID: uuid.NewString(), TargetKey: uuid.NewString(), CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now, LastTestStatus: &status})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(ctx), env.ID, row.ID) })
	return reports, env, row
}

func TestGrantDuringFirstListing(t *testing.T) {
	ctx := t.Context()
	reports, env, row := singleServerDirectory(t, "passed")
	pool := reports.pool
	targets := []authz.ZoneTarget{{ServerID: row.ID, ZoneID: "new"}}
	first := dbtest.ClaimInventory(t, pool, row, 51)
	reports.InvalidateUntrackedZones(ctx, env.ID, targets)
	inv := server.ServerInventory{RecordModel: "records"}
	c, err := reports.Checkpoint(ctx, &first, row.ConfigurationUpdatedAt, &inv)
	if err != nil {
		t.Fatal(err)
	}
	if err := reports.Publish(ctx, first, inv, c); err != nil {
		t.Fatal(err)
	}
	if rows, err := pool.ReadCensus(ctx, env.ID, nil, 0); err != nil || len(rows.Servers) != 1 || !rows.Servers[0].RefreshPending {
		t.Error("a listing begun before a grant swallowed its refresh")
	}
	// The outstanding listing must replace even a damaged observation
	// without depending on an overview visit to discard it first.
	reports.InvalidateUntrackedZones(ctx, env.ID, targets)
	store := dbtest.OpenSQL(t, db.TestDatabaseURL(t))
	if _, err := store.ExecContext(ctx, "UPDATE server_reports SET ciphertext = nonce WHERE server_id = $1", row.ID); err != nil {
		t.Fatal(err)
	}
	next := dbtest.ClaimInventory(t, pool, row, 52)
	inv.Zones = []server.InventoryZone{{ID: "new", Name: "new.test."}}
	if _, err = reports.Checkpoint(ctx, &next, row.ConfigurationUpdatedAt, &inv); err != nil {
		t.Fatal(err)
	}
	reports.InvalidateUntrackedZones(ctx, env.ID, targets)
	if view, err := reports.readEnvironment(ctx, env.ID, nil, 0); err != nil || len(view.Zones) != 1 || view.Zones[0].ZoneID != "new" || view.Servers[0].RefreshPending {
		t.Fatal("covered grant requested another listing or lost the new zone")
	}
}

func TestDirectoryRefreshDoesNotAdvanceOrPostponeSampling(t *testing.T) {
	ctx := t.Context()
	reports, env, row := singleServerDirectory(t, "passed")
	pool := reports.pool
	actor := authz.User(uuid.New())
	s, err := NewService(reports, pool, fakeAuthorizer{}, fakePathLister{}.ListEnvironmentPaths, pool)
	if err != nil {
		t.Fatal(err)
	}
	// Advance only this job's deadlines, without waiting for wall time.
	deadlines := dbtest.OpenSQL(t, db.TestDatabaseURL(t))
	checkpoint := func(a *db.ServerAttempt, serial int64) (server.ServerInventory, Checkpoint) {
		t.Helper()
		inv := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{
			{ID: "blue", Name: "blue.test.", Serial: &serial},
			{ID: "red", Name: "red/25.test.", Serial: new(int64(1))},
		}}
		c, err := reports.Checkpoint(ctx, a, row.ConfigurationUpdatedAt, &inv)
		if err != nil {
			t.Fatal(err)
		}
		return inv, c
	}
	publish := func(a db.ServerAttempt, inv server.ServerInventory, c Checkpoint) {
		t.Helper()
		for i := range inv.Zones {
			inv.Zones[i].Counts = &server.ZoneCounts{RecordsByType: map[string]int64{"A": a.JobID}}
		}
		if err := reports.Publish(ctx, a, inv, c); err != nil {
			t.Fatal(err)
		}
	}
	directory := func() Directory {
		t.Helper()
		page, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
		if err != nil || !page.Complete || len(page.Rows) != 2 {
			t.Fatalf("missing directory: %+v %v", page, err)
		}
		return page
	}
	observe := func(serial *int64) {
		t.Helper()
		if err := reports.ObserveZone(ctx, row, "blue", uuid.Nil, &server.Zone{Zone: connector.Zone{ID: "blue", Name: "blue.test.", Serial: serial}}); err != nil {
			t.Fatal(err)
		}
	}
	due := func() {
		t.Helper()
		res, err := deadlines.ExecContext(ctx, "UPDATE server_work SET due_at = 0 WHERE server_id = $1 AND kind = 'inventory' AND due_at > 0", row.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatal("periodic sampling deadline was not set")
		}
	}
	a := dbtest.ClaimInventory(t, pool, row, 101)
	inv, c := checkpoint(&a, 1)
	observe(new(int64(1)))
	summary, err := s.Environment(ctx, actor, env.ID)
	if err != nil || !summary.RefreshPending || !summary.Zones.Complete || summary.Records.Complete {
		t.Fatalf("dashboard stopped waiting for the first counts: %+v %v", summary.Servers, err)
	}
	publish(a, inv, c)
	summary, err = s.Environment(ctx, actor, env.ID)
	if err != nil || summary.RefreshPending || !summary.Records.Complete {
		t.Fatalf("dashboard did not settle after counting: %+v %v", summary.Servers, err)
	}
	observe(nil)
	first := directory()
	if first.RefreshPending || first.Rows[0].Copies[0].Counts == nil {
		t.Fatal("missing serial disputed a known sample")
	}
	scope := db.EnvironmentTargets{row.ID: {"red": true}}
	restricted, err := reports.prepare(ctx, env.ID, scope.ServerIDs())
	if err != nil {
		t.Fatal(err)
	}
	key, err := server.ZoneKey(reports.key, "blue")
	if err != nil {
		t.Fatal(err)
	}
	claim := func() db.ZoneRead {
		t.Helper()
		call, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		read, err := pool.ClaimZoneRead(call, db.ZoneRead{ID: uuid.New(), ServerID: row.ID, ZoneKey: key, Revision: "current"})
		if err != nil || read.ID == uuid.Nil {
			t.Fatalf("claim detail: %v", err)
		}
		read.Nonce, read.Ciphertext = []byte{1}, []byte{2}
		return read
	}
	read := claim()
	if err := pool.PublishZoneRead(ctx, read, uuid.Nil, 0); err != nil {
		t.Fatal(err)
	}
	live := []server.Zone{
		{Zone: connector.Zone{ID: "blue", Name: "blue.test.", Serial: new(int64(2))}},
		{Zone: connector.Zone{ID: "red", Name: "red/25.test.", Serial: new(int64(1))}},
	}
	if err := reports.ObservePage(ctx, row, live); err != nil {
		t.Fatal(err)
	}
	if live[0].ObservedCounts != nil || live[1].ObservedCounts == nil {
		t.Fatal("live page reused stale counts or lost unaffected observations")
	}
	if err := pool.CheckZoneRead(ctx, read); !errors.Is(err, db.ErrServerChanged) || directory().Rows[0].Copies[0].Counts != nil {
		t.Error("serial change on a live page left cached details or counts available")
	}
	observe(new(int64(3)))
	current, err := reports.current(ctx, env.ID, scope, 0, restricted)
	if err != nil || len(current.Zones) != 1 || current.Zones[0].Counts == nil || current.Servers[0].Pending {
		t.Fatalf("unrelated edits invalidated restricted view: %v", err)
	}
	pending := directory()
	if pending.Revision != first.Revision || pending.RefreshPending || pending.Rows[0].Copies[0].Counts != nil || pending.Rows[1].Copies[0].Counts == nil {
		t.Fatal("serial contradiction affected membership or unrelated counts")
	}
	checkOverview := func(want int64, pending bool) {
		t.Helper()
		got, err := s.Environment(ctx, actor, env.ID)
		if err != nil || got.RefreshPending != pending || !got.Records.Complete || len(got.Records.ByType) != 1 ||
			got.Records.ByType[0].Count != want || len(got.Servers) != 1 || got.Servers[0].RecordCount == nil || *got.Servers[0].RecordCount != want {
			t.Fatalf("overview counts: want %d pending=%v, got %+v: %v", want, pending, got.Records, err)
		}
	}
	checkOverview(202, true)
	idle := func() {
		t.Helper()
		if err := pool.ReserveServerWork(ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
			t.Fatal("count invalidation triggered a walk before the periodic deadline")
			return 0, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	idle()
	if err := s.RefreshDirectory(ctx, actor, env.ID); err != nil {
		t.Fatal(err)
	}
	a = dbtest.ClaimInventory(t, pool, row, 102)
	// The periodic deadline elapses during the requested listing. This walk
	// must neither sample nor advance the next cycle.
	due()
	inv, _ = checkpoint(&a, 3)
	if !a.ListingOnly || len(inv.DetailOrder) != 0 || directory().RefreshPending {
		t.Fatal("manual refresh started detail or failed to settle")
	}
	checkOverview(202, true)
	a = dbtest.ClaimInventory(t, pool, row, 103)
	inv, _ = checkpoint(&a, 3)
	if a.ListingOnly || len(inv.DetailOrder) != 2 {
		t.Fatal("manual refresh postponed the periodic cycle")
	}
	// A lost worker must leave that cycle due.
	if _, err := deadlines.ExecContext(ctx, "UPDATE server_work SET lease_until = 1 WHERE server_id = $1 AND kind = 'inventory'", row.ID); err != nil {
		t.Fatal(err)
	}
	a = dbtest.ClaimInventory(t, pool, row, 104)
	inv, c = checkpoint(&a, 3)
	observe(new(int64(4)))
	publish(a, inv, c)
	if page := directory(); page.RefreshPending || page.Rows[0].Copies[0].Counts != nil || page.Rows[1].Copies[0].Counts.RecordCount() != 104 {
		t.Fatal("late counts escaped the mark or hid unrelated measurements")
	}
	checkOverview(208, true)
	idle()
	due()
	a = dbtest.ClaimInventory(t, pool, row, 105)
	inv, c = checkpoint(&a, 4)
	checkOverview(208, true)
	publish(a, inv, c)
	checkOverview(210, false)
	last := directory()
	blue, red := last.Rows[0].Copies[0].Counts, last.Rows[1].Copies[0].Counts
	if last.RefreshPending || first.Revision != last.Revision || blue == nil || blue.RecordCount() != 105 || red == nil || red.RecordCount() != 105 {
		t.Fatalf("periodic recovery lost counts: %+v", last)
	}
	// A changed name without a canonical apex is still a replacement.
	replacement := &server.Zone{Zone: connector.Zone{ID: "red", Name: "other/25.test.", Serial: new(int64(2))}}
	if err := reports.ObserveZone(ctx, row, "red", uuid.Nil, replacement); err != nil {
		t.Fatal(err)
	}
	summary, err = s.Environment(ctx, actor, env.ID)
	if err != nil || summary.Records.Complete || len(summary.Records.ByType) != 1 || summary.Records.ByType[0].Count != 105 {
		t.Fatalf("reused ID retained the previous zone's totals: %+v %v", summary.Records, err)
	}

	// An external change can revert without either listing seeing it.
	// An exact read that saw the intermediate zone must now expire.
	read = claim()
	temporary := &server.Zone{Zone: connector.Zone{ID: "blue", Name: "blue.test.", Kind: "partial"}}
	if err := reports.ObserveZone(ctx, row, "blue", read.ID, temporary); err != nil {
		t.Fatal(err)
	}
	if err := pool.PublishZoneRead(ctx, read, uuid.Nil, 0); err != nil {
		t.Fatalf("the winning detail was discarded before a new listing: %v", err)
	}
	if err := s.RefreshDirectory(ctx, actor, env.ID); err != nil {
		t.Fatal(err)
	}
	a = dbtest.ClaimInventory(t, pool, row, 106)
	checkpoint(&a, 4)
	if err := pool.CheckZoneRead(ctx, read); !errors.Is(err, db.ErrServerChanged) {
		t.Fatalf("contradicted detail survived matching listings: %v", err)
	}
}

func TestListingRetiresOnlyOlderAliasSamples(t *testing.T) {
	ctx := t.Context()
	reports, env, source := singleServerDirectory(t, "passed")
	pool := reports.pool
	var job int64
	collect := func(row db.ServerRecord, name string, serial int64) {
		t.Helper()
		job++
		a := dbtest.ClaimInventory(t, pool, row, job)
		inv := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{
			{ID: "blue", Name: name, Serial: &serial, Counts: &server.ZoneCounts{RecordsByType: map[string]int64{}}},
			{ID: "red", Name: "red.test.", Counts: &server.ZoneCounts{RecordsByType: map[string]int64{}}},
		}}
		c, err := reports.Checkpoint(ctx, &a, row.ConfigurationUpdatedAt, &inv)
		if err != nil {
			t.Fatal(err)
		}
		if err := reports.Publish(ctx, a, inv, c); err != nil {
			t.Fatal(err)
		}
	}
	collect(source, "blue.test.", 1)
	alias := func(name string, serial int64) db.ServerRecord {
		t.Helper()
		row := source
		row.ID, row.Name = uuid.New(), name+uuid.NewString()
		row, err := pool.CreateServer(ctx, row)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(ctx), env.ID, row.ID) })
		collect(row, name, serial)
		return row
	}
	old, current := alias("blue.test.", 1), alias("blue.test.", 2)
	reused := alias("old.test.", 2)
	if err := pool.RequestZoneRefresh(ctx, env.ID, []uuid.UUID{source.ID}); err != nil {
		t.Fatal(err)
	}
	collect(source, "blue.test.", 2)
	// Read each alias in isolation, as a caller who cannot see the source.
	for _, row := range []db.ServerRecord{old, current, reused} {
		view, err := reports.readEnvironment(ctx, env.ID, db.EnvironmentTargets{row.ID: nil}, 0)
		if err != nil || len(view.Zones) != 2 || view.Zones[1].Counts == nil || (view.Zones[0].Counts != nil) != (row.ID == current.ID) || view.Servers[0].RefreshPending {
			t.Fatalf("wrong counts or listing demand for alias %s: %v", row.Name, err)
		}
	}
}

func TestDirectoryRechecksCarriedCountExpiry(t *testing.T) {
	ctx := t.Context()
	reports, env, row := singleServerDirectory(t, "passed")
	pool, now := reports.pool, env.CreatedAt
	a := dbtest.ClaimInventory(t, pool, row, 101)
	inv := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "older"}, {ID: "fresh"}}}
	c, err := reports.Checkpoint(ctx, &a, row.ConfigurationUpdatedAt, &inv)
	if err != nil {
		t.Fatal(err)
	}
	// A newer catalog carried two counts. Only the first expired
	// between the initial projection and the final database read.
	c.report.ObservedAt, c.report.CompletedAt = now.Add(-2*time.Minute).UnixMicro(), now.Add(-time.Minute).UnixMicro()
	for i, age := range []time.Duration{db.ReportLifetime, 15 * time.Minute} {
		c.data.Zones[i].Counts = &server.ObservedZoneCounts{
			ObservedAt: now.Add(-age), ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"A": 1}},
		}
	}
	if err := reports.Publish(ctx, a, inv, c); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.ReadCensus(ctx, env.ID, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	rows.Now = now.Add(-time.Second)
	var cache publications
	before, _ := reports.project(ctx, rows, nil, &cache, directoryView)
	if len(before.Zones) != 2 || before.Zones[0].Counts == nil || before.Zones[1].Counts == nil {
		t.Fatal("expected both carried samples before expiry")
	}
	after, err := reports.current(ctx, env.ID, nil, 0, cache)
	if err != nil || len(after.Zones) != 2 || after.Zones[0].Counts != nil || after.Zones[1].Counts == nil {
		t.Fatalf("expiry failed to retire only the old count: %v", err)
	}
}

func TestDirectoryRefreshRetainsOfflineDemand(t *testing.T) {
	ctx := t.Context()
	reports, env, row := singleServerDirectory(t, "failed")
	pool := reports.pool
	actor := authz.User(uuid.New())
	s, err := NewService(reports, pool, fakeAuthorizer{}, fakePathLister{}.ListEnvironmentPaths, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshDirectory(ctx, actor, env.ID); err != nil {
		t.Fatal(err)
	}
	page, err := s.Directory(ctx, actor, env.ID, DirectoryQuery{})
	if err != nil || !page.RefreshFailed || page.RefreshPending || page.Complete {
		t.Fatalf("failed refresh not reported: %+v %v", page, err)
	}
	if err := pool.ReserveServerWork(ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
		t.Fatal("scheduled work on an offline connection")
		return 0, nil
	}); err != nil {
		t.Fatal(err)
	}
	row.LastTestStatus = new("passed")
	if _, err := pool.UpdateServerDiagnostics(ctx, row, db.ServerDiagnosticsRevision{ConfigurationUpdatedAt: row.ConfigurationUpdatedAt}); err != nil {
		t.Fatal(err)
	}
	view, err := pool.ReadCensus(ctx, env.ID, nil, 0)
	if err != nil || len(view.Servers) != 1 || !view.Servers[0].RefreshPending {
		t.Fatalf("recovery lost refresh demand: %v", err)
	}
}
