package census

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

func TestCanceledReaderLeavesSharedCensusRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var reports Reports
		id := uuid.New()
		release := make(chan struct{})
		reports.inflight.DoChan("rows:"+id.String()+":true:[]", func() (any, error) {
			<-release
			return publications{}, nil
		})
		read := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				_, err := reports.prepare(ctx, id, nil)
				done <- err
			}()
			return done
		}
		ctx, cancel := context.WithCancel(t.Context())
		canceled, active := read(ctx), read(t.Context())
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(canceled) != 1 || len(active) != 0 {
			t.Error("only the canceled reader should return before the shared read finishes")
		}
		close(release)
		if err := <-canceled; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled reader: %v", err)
		}
		if err := <-active; err != nil {
			t.Errorf("active reader: %v", err)
		}
	})
}

func testReports(t *testing.T) *Reports {
	t.Helper()
	var raw [secrets.MasterKeySize]byte
	rand.Read(raw[:])
	key, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return NewReports(nil, key)
}

func TestReportBindsEncryptedDirectoryAndCounts(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := db.ServerAttempt{ServerID: uuid.New(), JobID: 7, Revision: 13, StartedAt: now.Add(-time.Second).UnixMicro()}
	inventory := server.ServerInventory{
		RecordModel: "records", Zones: []server.InventoryZone{{
			ID: "opaque/Scope-A", Name: "name.example.", Kind: "Native", DNSSEC: server.DNSSECUnknown,
			Counts: &server.ZoneCounts{RecordsByType: map[string]int64{"TXT": 3}},
		}},
	}
	reports := testReports(t)
	report, err := sealSample(reports, a, now, now, inventory)
	if err != nil {
		t.Fatal(err)
	}
	value, err := reports.open(report, now)
	if err != nil || len(value.Zones) != 1 || value.Zones[0].Counts == nil || len(value.Zones[0].Counts.RecordsByType) != 1 || value.Zones[0].Counts.RecordsByType["TXT"] != 3 {
		t.Fatalf("read aggregate: %v", err)
	}
	z := value.Zones[0]
	live := liveZone{zone: &server.Zone{}, identity: z.Identity}
	_, matches := value.compare(map[string]liveZone{z.ID: live, "opaque/scope-A": live})
	if len(matches) != 1 || matches[z.ID] == nil {
		t.Fatal("opaque zone IDs must be case sensitive")
	}
	counts := matches[z.ID].counts(db.InventoryMark{}, now)
	if counts == nil || counts.RecordCount() != 3 || counts.RRsetCount() != nil ||
		!counts.ObservedAt.Equal(now) || !counts.ExpiresAt().Equal(now.Add(db.ReportLifetime)) {
		t.Fatalf("incorrect individual record observation: %+v", counts)
	}
	live.identity.Kind = "secondary"
	change, matches := value.compare(map[string]liveZone{z.ID: live})
	if len(matches) != 0 || len(change.Membership) != 1 {
		t.Fatal("applied counts from a different zone kind")
	}
	if z.ID != "opaque/Scope-A" || z.Name != "name.example." || bytes.Contains(report.Ciphertext, []byte("name.example.")) {
		t.Fatal("directory lost the zone identity or exposed its plaintext name")
	}
	for _, change := range []func(*db.ServerReport){
		func(r *db.ServerReport) { r.ServerID = uuid.New() },
		func(r *db.ServerReport) { r.JobID++ },
		func(r *db.ServerReport) { r.Revision++ },
		func(r *db.ServerReport) { r.ObservedAt++ },
		func(r *db.ServerReport) { r.CompletedAt++ },
		func(r *db.ServerReport) { r.Version++ },
		func(r *db.ServerReport) { r.Ciphertext = append([]byte(nil), r.Ciphertext...); r.Ciphertext[0] ^= 1 },
	} {
		broken := report
		change(&broken)
		if _, err := reports.open(broken, now); err == nil {
			t.Fatal("accepted a substituted report")
		}
	}
	if _, err := reports.open(report, now.Add(time.Microsecond)); err == nil {
		t.Fatal("accepted report under changed settings")
	}
}

func TestEncryptedProjectionUsesOnlyTheAuthorizedPair(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	env, id := uuid.New(), uuid.New()
	configured := now.Add(-time.Hour)
	a := db.ServerAttempt{ServerID: id, Revision: 7, JobID: 13, StartedAt: now.Add(-16 * time.Minute).UnixMicro()}
	inventory := server.ServerInventory{RecordModel: "rrsets", Zones: []server.InventoryZone{
		{ID: "scope/a", Kind: "Native", DNSSEC: server.DNSSECUnknown, Counts: &server.ZoneCounts{RecordsByType: map[string]int64{"TXT": 7}, RRsetsByType: map[string]int64{"TXT": 1}}},
		{ID: "scope/A", Kind: "Primary", DNSSEC: server.DNSSECSigned},
		{ID: "empty", Kind: "Native", DNSSEC: server.DNSSECUnsigned, Counts: &server.ZoneCounts{RecordsByType: map[string]int64{}, RRsetsByType: map[string]int64{}}},
	}}
	writer := testReports(t)
	report, err := sealSample(writer, a, configured, now, inventory)
	if err != nil {
		t.Fatal(err)
	}
	reader := NewReports(nil, writer.key)
	data, err := reader.open(report, configured)
	if err != nil {
		t.Fatal(err)
	}
	empty := data.Zones[2].counts(db.InventoryMark{}, now)
	if data.Zones[1].counts(db.InventoryMark{}, now) != nil || empty == nil || empty.RecordCount() != 0 || empty.RRsetCount() == nil || *empty.RRsetCount() != 0 {
		t.Fatal("incomplete and measured empty zones must remain distinct")
	}
	scope := db.EnvironmentTargets{db.ServerParent(id): {"scope/a": true}}
	rows := db.InventoryRows{CensusRows: db.CensusRows{Now: now, Environments: []db.EnvironmentRecord{{ID: env, Name: "test"}}}, Servers: []db.ObservedServer{{
		ServerRecord: db.ServerRecord{ID: id, EnvironmentID: env, ProviderID: "test", TargetKey: "test", ConfigurationUpdatedAt: configured}, ServerReport: report, Failures: 1,
	}}}
	view, _ := reader.project(t.Context(), rows, scope, new(publications), overviewView)
	summary := summarizeScopedEnvironment(view, env, scope)
	if summary.CollectedAt != nil || summary.RefreshPending || len(summary.Servers) != 1 {
		t.Fatal("wrong observation age or pending state")
	}
	item := summary.Servers[0]
	if item.ZoneCount == nil || *item.ZoneCount != 1 || item.RecordCount == nil || *item.RecordCount != 7 || item.Incomplete || !item.ObservedAt.IsZero() || item.RefreshFailed {
		t.Fatal("a hidden incomplete zone or the RRset series changed the selected counts")
	}
	if summary.Zones.DNSSEC.Unknown != 1 || summary.Zones.DNSSEC.Signed != 0 || !summary.Records.Complete || len(summary.Records.ByType) != 1 || summary.Records.ByType[0].Key != "TXT" {
		t.Fatal("hidden observations affected the breakdown")
	}
	rows.Servers[0].Marks = map[string]db.InventoryMark{data.Zones[0].Identity.Object: {Revision: 1}}
	view, _ = reader.project(t.Context(), rows, scope, new(publications), overviewView)
	if got := summarizeScopedEnvironment(view, env, scope); !got.RefreshPending || !got.Records.Complete {
		t.Fatal("lost covered observations while refreshing")
	}
	metrics, _ := reader.project(t.Context(), rows, nil, new(publications), metricView)
	if metricRecords(metrics) != 0 {
		t.Fatal("dashboard observations leaked into current record gauges")
	}
	scope[db.ServerParent(id)]["new"] = true
	for _, partial := range []bool{true, false} {
		if !partial {
			delete(scope[db.ServerParent(id)], "scope/a")
		}
		for _, pending := range []bool{false, true} {
			view.Servers[0].Pending = pending
			got := summarizeScopedEnvironment(view, env, scope)
			if got.Zones.Complete || got.Records.Complete || got.Servers[0].ZoneCount != nil || got.Servers[0].RecordCount != nil {
				t.Fatalf("report claimed full coverage of a new scope (partial=%t, pending=%t)", partial, pending)
			}
			if got.CollectedAt != nil || got.Servers[0].RefreshFailed {
				t.Fatalf("observation metadata did not match coverage (partial=%t)", partial)
			}
		}
	}
}

func TestMetricRefreshReusesOnlyCurrentReports(t *testing.T) {
	r := testReports(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	rows := db.InventoryRows{CensusRows: db.CensusRows{Now: now}}
	for i, completed := range []time.Time{now.Add(-db.ReportLifetime + 2*time.Second), now} {
		id := uuid.New()
		a := db.ServerAttempt{ServerID: id, Revision: 1, JobID: int64(i + 1), StartedAt: completed.UnixMicro()}
		report, err := sealSample(r, a, now, completed, server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "opaque", Counts: &server.ZoneCounts{RecordsByType: map[string]int64{}}}}})
		if err != nil {
			t.Fatal(err)
		}
		rows.Servers = append(rows.Servers, db.ObservedServer{ServerRecord: db.ServerRecord{ID: id, ProviderID: "test", TargetKey: id.String(), ConfigurationUpdatedAt: now}, ServerReport: report})
	}
	var cache publications
	view, _ := r.project(t.Context(), rows, nil, &cache, metricView)
	if len(view.Servers) != 2 || len(view.Zones) != 1 || view.Zones[0].ServerID != rows.Servers[1].ID || len(cache) != 1 {
		t.Fatal("expiring counts affected unrelated gauges")
	}
	overview, _ := r.project(t.Context(), rows, nil, new(publications), overviewView)
	if len(overview.Zones) != 2 {
		t.Fatal("early metrics expiry affected the overview")
	}
	row := &rows.Servers[1]
	current := row.ServerReport
	row.Ciphertext = nil
	row.Name = "renamed"
	view, _ = r.project(t.Context(), rows, nil, &cache, metricView)
	if len(view.Zones) != 1 || view.Zones[0].ServerName != "renamed" {
		t.Fatal("unchanged report lost its counts or retained stale metadata")
	}
	row.Revision++
	view, _ = r.project(t.Context(), rows, nil, &cache, metricView)
	if len(view.Zones) != 0 || len(cache) != 0 {
		t.Fatal("reused counts under a different report binding")
	}
	row.ServerReport = current
	r.project(t.Context(), rows, nil, &cache, metricView)
	row.ServerReport = db.ServerReport{}
	view, _ = r.project(t.Context(), rows, nil, &cache, metricView)
	if len(view.Zones) != 0 || len(cache) != 0 {
		t.Fatal("retained a suppressed report")
	}
}

func sealSample(r *Reports, a db.ServerAttempt, configured, at time.Time, inventory server.ServerInventory) (db.ServerReport, error) {
	data, err := r.directory(inventory)
	if err != nil {
		return db.ServerReport{}, err
	}
	checkpoint := Checkpoint{data: data, report: db.ServerReport{CompletedAt: at.UnixMicro()}}
	if err := checkpoint.enrich(inventory); err != nil {
		return db.ServerReport{}, err
	}
	return r.seal(db.ServerReport{ServerID: a.ServerID, JobID: a.JobID, Revision: a.Revision, ObservedAt: a.StartedAt, CompletedAt: at.UnixMicro()}, configured, checkpoint.data)
}

func TestListingCarriesDatedSamplesWithoutRequestingDetail(t *testing.T) {
	r := testReports(t)
	zones := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "red", Name: "red.example."}, {ID: "blue", Name: "blue.example."}}}
	old, err := r.directory(zones)
	if err != nil {
		t.Fatal(err)
	}
	sampled := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	old.Zones[0].DNSSEC = DNSSECSigned
	zones.Zones[0].DNSSEC = server.DNSSECDeferred
	for i := range old.Zones {
		old.Zones[i].Counts = &server.ObservedZoneCounts{ObservedAt: sampled, ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"A": 5}}}
	}
	data, err := r.directory(zones)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := Checkpoint{data: data, report: db.ServerReport{CompletedAt: sampled.Add(29 * time.Minute).UnixMicro()}}
	marks := map[string]db.InventoryMark{old.Zones[1].Identity.Object: {Revision: 5}}
	checkpoint.prepare(&zones, old, marks, nil, db.ServerAttempt{ListingOnly: true, Revision: 5})
	if len(zones.DetailOrder) != 0 || data.Zones[1].Counts == nil || !data.Zones[1].Counts.ObservedAt.Equal(sampled) || !data.Zones[1].CountsStale {
		t.Fatal("listing requested detail or credited the edited count as fresh")
	}
	red := data.Zones[0].counts(db.InventoryMark{}, sampled.Add(29*time.Minute))
	if red == nil || red.RecordCount() != 5 || !red.ObservedAt.Equal(sampled) || data.Zones[0].DNSSEC != DNSSECSigned {
		t.Fatal("listing changed the neighboring sample")
	}
}

func TestInterruptedDetailRetainsSigningWithoutInventingCounts(t *testing.T) {
	c := Checkpoint{data: reportData{Zones: []reportZone{{ID: "blue"}}}}
	err := c.enrich(server.ServerInventory{Zones: []server.InventoryZone{{ID: "blue", DNSSEC: server.DNSSECSigned}}})
	if err != nil || c.data.Zones[0].DNSSEC != server.DNSSECSigned || c.data.Zones[0].Counts != nil {
		t.Fatal("interrupted record read lost signing or completed the count")
	}
}

func TestInterruptedListingRetainsOnlyUnexpiredCountsForTheSameZone(t *testing.T) {
	r := testReports(t)
	sampled := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	inv := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{
		{ID: "edited", Name: "edited.test.", Serial: new(int64(1))},
		{ID: "reused", Name: "0/25.2.0.192.in-addr.arpa.", Serial: new(int64(1))},
	}}
	old, err := r.directory(inv)
	if err != nil {
		t.Fatal(err)
	}
	for i := range old.Zones {
		old.Zones[i].Counts = &server.ObservedZoneCounts{ObservedAt: sampled, ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"A": 3}}}
	}
	// The provider changed independently, so there is no Izena write mark.
	inv.Zones[0].Serial = new(int64(2))
	inv.Zones[1].Name, inv.Zones[1].Serial = "128/25.2.0.192.in-addr.arpa.", new(int64(2))
	data, err := r.directory(inv)
	if err != nil {
		t.Fatal(err)
	}
	deadline := sampled.Add(db.ReportLifetime)
	now := deadline.Add(-time.Second)
	c := Checkpoint{data: data, report: db.ServerReport{CompletedAt: now.UnixMicro()}}
	c.prepare(&inv, old, nil, nil, db.ServerAttempt{})
	if !slices.Equal(inv.DetailOrder, []int{1, 0}) || inv.Zones[0].ID != "edited" {
		t.Fatal("missing sample should be visited first without moving the listed zones")
	}
	id, env := uuid.New(), uuid.New()
	report, err := r.seal(db.ServerReport{ServerID: id, JobID: 1, Revision: 1, ObservedAt: now.UnixMicro(), CompletedAt: now.UnixMicro()}, sampled, data)
	if err != nil {
		t.Fatal(err)
	}
	data, err = r.open(report, sampled)
	if err != nil {
		t.Fatal(err)
	}
	if data.Zones[0].counts(db.InventoryMark{}, now) != nil {
		t.Fatal("the new serial inherited the old operational count")
	}
	rows := db.InventoryRows{CensusRows: db.CensusRows{Now: now, Environments: []db.EnvironmentRecord{{ID: env}}}, Servers: []db.ObservedServer{{
		ServerRecord: db.ServerRecord{ID: id, EnvironmentID: env, ProviderID: "test", TargetKey: "test", ConfigurationUpdatedAt: sampled}, ServerReport: report,
	}}}
	view, _ := r.project(t.Context(), rows, nil, new(publications), overviewView)
	got := summarizeScopedEnvironment(view, env, nil)
	if !got.RefreshPending || got.Records.Complete || len(got.Records.ByType) != 1 || got.Records.ByType[0].Count != 3 ||
		got.CollectedAt == nil || !got.CollectedAt.Equal(sampled) || got.ExpiresAt == nil || !got.ExpiresAt.Equal(deadline) {
		t.Errorf("overview lost the original deadline or reused a different zone's count: %+v", got.Records)
	}
	rows.Now = deadline
	view, _ = r.project(t.Context(), rows, nil, new(publications), overviewView)
	if metricRecords(view) != 0 {
		t.Fatal("overview served an expired count")
	}
}
