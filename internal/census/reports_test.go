package census

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
)

func testReports(t *testing.T, labels bool) *Reports {
	t.Helper()
	var raw [secrets.MasterKeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	key, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return NewReports(nil, key, labels)
}

func TestReportRetainsOnlyCountsAndBindsPublication(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := db.ServerAttempt{ServerID: uuid.New(), JobID: 7, Generation: 13, StartedAt: now.Add(-time.Second).UnixMicro()}
	inventory := server.ServerInventory{
		RecordModel: "records", Zones: []server.InventoryZone{{ID: "opaque/Scope-A", Name: "name.example.", Kind: "Native", DNSSEC: server.DNSSECUnknown}},
		Records: []server.InventoryRecord{{ZoneID: "opaque/Scope-A", ZoneName: "name.example.", Type: "TXT", Model: "records", Count: 3}},
	}
	for _, labels := range []bool{false, true} {
		reports := testReports(t, labels)
		report, err := reports.seal(a, now, now, inventory)
		if err != nil {
			t.Fatal(err)
		}
		value, err := reports.open(report, now)
		if err != nil || len(value.Zones) != 1 || len(value.Zones[0].Counts) != 1 || value.Zones[0].Counts[0].Count != 3 {
			t.Fatalf("read aggregate: %v", err)
		}
		z := value.Zones[0]
		page := make([]server.Zone, 2)
		page[0].ID, page[1].ID = "opaque/scope-A", "opaque/Scope-A"
		reports.applyZoneCounts(page, report, value)
		counts := page[1].ObservedCounts
		if page[0].ObservedCounts != nil || counts == nil || counts.RecordCount != 3 || counts.RRsetCount != nil ||
			!counts.ObservedAt.Equal(time.UnixMicro(a.StartedAt)) || !counts.ExpiresAt.Equal(now.Add(db.ReportLifetime)) {
			t.Fatalf("incorrect individual record observation: %+v", counts)
		}
		if (z.ID == "opaque/Scope-A") != labels || (z.Name == "name.example.") != labels || bytes.Contains(report.Ciphertext, []byte("name.example.")) {
			t.Fatal("provider identifiers escaped the label policy")
		}
		if !labels && (z.ID != "" || z.Name != "" || z.Key == "") {
			t.Fatal("unlabeled bucket includes identifiable data or lacks its digest")
		}
		for _, change := range []func(*db.ServerReport){
			func(r *db.ServerReport) { r.ServerID = uuid.New() },
			func(r *db.ServerReport) { r.JobID++ },
			func(r *db.ServerReport) { r.Generation++ },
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
}

func TestEncryptedProjectionUsesOnlyTheAuthorizedPair(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	env, id := uuid.New(), uuid.New()
	configured := now.Add(-time.Hour)
	a := db.ServerAttempt{ServerID: id, Generation: 7, JobID: 13, StartedAt: now.Add(-16 * time.Minute).UnixMicro()}
	inventory := server.ServerInventory{RecordModel: "rrsets", Zones: []server.InventoryZone{
		{ID: "scope/a", Kind: "Native", DNSSEC: server.DNSSECUnknown},
		{ID: "scope/A", Kind: "Primary", DNSSEC: server.DNSSECSigned, RecordsIncomplete: true},
		{ID: "empty", Kind: "Native", DNSSEC: server.DNSSECUnsigned},
	}, Records: []server.InventoryRecord{
		{ZoneID: "scope/a", Type: "TXT", Model: "records", Count: 7},
		{ZoneID: "scope/a", Type: "TXT", Model: "rrsets", Count: 1},
		{ZoneID: "scope/A", Type: "A", Model: "records", Count: 82},
	}}
	for _, labels := range []bool{false, true} {
		writer := testReports(t, labels)
		report, err := writer.seal(a, configured, now, inventory)
		if err != nil {
			t.Fatal(err)
		}
		reader := NewReports(nil, writer.key, !labels)
		data, err := reader.open(report, configured)
		if err != nil {
			t.Fatal("a different local exporter changed overview availability")
		}
		page := make([]server.Zone, 2)
		page[0].ID, page[1].ID = "scope/A", "empty"
		reader.applyZoneCounts(page, report, data)
		empty := page[1].ObservedCounts
		if page[0].ObservedCounts != nil || empty == nil || empty.RecordCount != 0 || empty.RRsetCount == nil || *empty.RRsetCount != 0 {
			t.Fatal("incomplete and measured empty zones must remain distinct")
		}
		key, err := reader.zoneKey(id, "scope/a")
		if err != nil {
			t.Fatal(err)
		}
		scope := &censusScope{servers: map[uuid.UUID]bool{id: false}, zones: map[authz.ZoneTarget]bool{{ServerID: id, ZoneID: "scope/a"}: true}}
		rows := db.CensusRows{Now: now, Environments: []db.EnvironmentRecord{{ID: env, Name: "test"}}, Servers: []db.ObservedServer{{
			ServerRecord: db.ServerRecord{ID: id, EnvironmentID: env, ProviderID: "test", ConfigurationUpdatedAt: configured}, ServerReport: report, Failures: 1,
		}}}
		view, _ := reader.project(t.Context(), rows, map[string]string{key: "scope/a"}, nil)
		summary := summarizeScopedEnvironment(view, env, scope)
		if summary.CollectedAt == nil || summary.CollectedAt.UnixMicro() != a.StartedAt || summary.RefreshPending || len(summary.Servers) != 1 {
			t.Fatal("wrong observation age or pending state")
		}
		item := summary.Servers[0]
		if item.ZoneCount == nil || *item.ZoneCount != 1 || item.RecordCount == nil || *item.RecordCount != 7 || item.Incomplete || item.InventoryState != "stale" || !item.RefreshFailed {
			t.Fatal("a hidden incomplete zone or the RRset series changed the selected counts")
		}
		if summary.Zones.DNSSEC.Unknown != 1 || summary.Zones.DNSSEC.Signed != 0 || !summary.Records.Complete || len(summary.Records.ByType) != 1 || summary.Records.ByType[0].Type != "TXT" {
			t.Fatal("hidden observations affected the breakdown")
		}
		view.Servers[0].Pending = true
		if got := summarizeScopedEnvironment(view, env, scope); !got.RefreshPending || !got.Records.Complete {
			t.Fatal("lost covered observations while refreshing")
		}
		scope.zones[authz.ZoneTarget{ServerID: id, ZoneID: "new"}] = true
		for _, partial := range []bool{true, false} {
			if !partial {
				delete(scope.zones, authz.ZoneTarget{ServerID: id, ZoneID: "scope/a"})
			}
			got := summarizeScopedEnvironment(view, env, scope)
			if got.Zones.Complete || got.Records.Complete || got.Servers[0].ZoneCount != nil || got.Servers[0].RecordCount != nil {
				t.Fatalf("pending report claimed full coverage of a new scope (partial=%t)", partial)
			}
			if (got.CollectedAt != nil) != partial || got.Servers[0].RefreshFailed != partial {
				t.Fatalf("observation metadata did not match coverage (partial=%t)", partial)
			}
		}
	}
}

func TestMetricRefreshReusesOnlyCurrentReports(t *testing.T) {
	r := testReports(t, true)
	now := time.Now().UTC().Truncate(time.Microsecond)
	rows := db.CensusRows{Now: now}
	for i, completed := range []time.Time{now.Add(-db.ReportLifetime + 2*time.Second), now} {
		id := uuid.New()
		a := db.ServerAttempt{ServerID: id, Generation: 1, JobID: int64(i + 1), StartedAt: completed.UnixMicro()}
		report, err := r.seal(a, now, completed, server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "opaque"}}})
		if err != nil {
			t.Fatal(err)
		}
		rows.Servers = append(rows.Servers, db.ObservedServer{ServerRecord: db.ServerRecord{ID: id, ConfigurationUpdatedAt: now}, ServerReport: report})
	}
	var cache metricReports
	view, _ := r.project(t.Context(), rows, nil, &cache)
	if len(view.Servers) != 2 || len(view.Zones) != 1 || view.Zones[0].ServerID != rows.Servers[1].ID || len(cache.byJob) != 1 {
		t.Fatal("expiring counts affected unrelated gauges")
	}
	overview, _ := r.project(t.Context(), rows, nil, nil)
	if len(overview.Zones) != 2 {
		t.Fatal("early metrics expiry affected the overview")
	}
	row := &rows.Servers[1]
	current := row.ServerReport
	row.Ciphertext = nil
	row.Name = "renamed"
	view, _ = r.project(t.Context(), rows, nil, &cache)
	if len(view.Zones) != 1 || view.Zones[0].ServerName != "renamed" {
		t.Fatal("unchanged report lost its counts or retained stale metadata")
	}
	row.Generation++
	view, _ = r.project(t.Context(), rows, nil, &cache)
	if len(view.Zones) != 0 || len(cache.byJob) != 0 {
		t.Fatal("reused counts under a different report binding")
	}
	row.ServerReport = current
	r.project(t.Context(), rows, nil, &cache)
	row.ServerReport = db.ServerReport{}
	view, _ = r.project(t.Context(), rows, nil, &cache)
	if len(view.Zones) != 0 || len(cache.byJob) != 0 {
		t.Fatal("retained a suppressed report")
	}
}

func TestMetricRefreshWaitsForRequestedLabels(t *testing.T) {
	r := testReports(t, false)
	r.pool = &db.Pool{} // An unavailable database must leave the request retryable.
	now := time.Now().UTC().Truncate(time.Microsecond)
	a := db.ServerAttempt{ServerID: uuid.New(), Generation: 1, JobID: 1, StartedAt: now.UnixMicro()}
	inventory := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "opaque"}}}
	report, err := r.seal(a, now, now, inventory)
	if err != nil {
		t.Fatal(err)
	}
	rows := db.CensusRows{Now: now, Servers: []db.ObservedServer{{
		ServerRecord: db.ServerRecord{ID: a.ServerID, ConfigurationUpdatedAt: now}, ServerReport: report,
	}}}
	var cache metricReports
	view, _ := r.project(t.Context(), rows, nil, &cache)
	if len(cache.byJob) != 0 || view.Servers[0].ZonesRead {
		t.Fatal("failed label request was cached or published")
	}

	// After a successful request the database omits the unchanged payload.
	cache.byJob[a.JobID] = metricReport{pendingLabels: true, binding: string(reportBinding(report, now)),
		nonce: string(report.Nonce), version: report.Version}
	rows.Servers[0].Ciphertext = nil
	view, _ = r.project(t.Context(), rows, nil, &cache)
	if !cache.byJob[a.JobID].pendingLabels || view.Servers[0].ZonesRead {
		t.Fatal("pending request was lost or published as an empty inventory")
	}
	r.labels = true
	a.JobID++
	rows.Servers[0].ServerReport, err = r.seal(a, now, now, inventory)
	if err != nil {
		t.Fatal(err)
	}
	view, _ = r.project(t.Context(), rows, nil, &cache)
	if len(cache.byJob) != 1 || len(view.Zones) != 1 || view.Zones[0].ZoneID != "opaque" {
		t.Fatal("labeled replacement did not supersede pending request")
	}
}

func TestUnavailablePendingAndMeasuredEmptyReports(t *testing.T) {
	r := testReports(t, false)
	now := time.Now().UTC().Truncate(time.Microsecond)
	env, id := uuid.New(), uuid.New()
	row := db.ObservedServer{ServerRecord: db.ServerRecord{ID: id, EnvironmentID: env, ConfigurationUpdatedAt: now}}
	check := func(state string, measured bool) {
		t.Helper()
		view, _ := r.project(t.Context(), db.CensusRows{Now: now, Environments: []db.EnvironmentRecord{{ID: env}}, Servers: []db.ObservedServer{row}}, nil, nil)
		s := summarizeScopedEnvironment(view, env, nil)
		item := s.Servers[0]
		if item.InventoryState != state || item.RefreshFailed != (measured && row.Failures > 0) || s.RefreshPending != (state == "pending") || (s.CollectedAt != nil) != measured || (item.ZoneCount != nil) != measured || (item.RecordCount != nil) != measured {
			t.Fatalf("expected %s, measured %v", state, measured)
		}
		if measured && (*item.ZoneCount != 0 || *item.RecordCount != 0) {
			t.Fatal("expected a measured zero")
		}
	}
	check("pending", false)
	row.Failures = 1
	check("unavailable", false)
	row.Failures = 0
	var err error
	row.ServerReport, err = r.seal(db.ServerAttempt{ServerID: id, Generation: 1, JobID: 2, StartedAt: now.UnixMicro()}, now, now, server.ServerInventory{RecordModel: "records"})
	if err != nil {
		t.Fatal(err)
	}
	check("current", true)
	row.Pending = true
	check("pending", true)
	row.Failures = 1
	check("pending", true)
}
