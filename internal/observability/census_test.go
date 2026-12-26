package observability

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/server"
)

type fixedCensus struct{ snapshot census.Snapshot }

func (c fixedCensus) Snapshot() (census.Snapshot, bool) { return c.snapshot, true }

func TestCensusMetricsPublishTheSnapshot(t *testing.T) {
	environmentID, serverID, failedID := uuid.New(), uuid.New(), uuid.New()
	telemetry := newPrometheusTelemetry(t)
	err := telemetry.RegisterCensus(fixedCensus{snapshot: census.Snapshot{
		LogicalIncomplete: true, PublisherEpoch: 5, AsOf: time.Unix(800, 0), AuditAsOf: time.Unix(600, 0),
		Environments: []census.Environment{{ID: environmentID, Name: "Production"}},
		Servers: []census.Server{
			{
				ID: serverID, EnvironmentID: environmentID, EnvironmentName: "Production", Name: "primary", Provider: "fixture-dns",
				DaemonType: "authoritative", TestStatus: "passed", ZonesRead: true,
			},
			{
				ID: failedID, EnvironmentID: environmentID, EnvironmentName: "Production", Name: "standby", Provider: "fixture-dns",
				DaemonType: "unknown", TestStatus: "failed",
			},
		},
		Zones: []census.Zone{
			{
				EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
				ZoneID: "zone", ZoneName: "example.test.", Provider: "fixture-dns", Kind: "Native", DNSSEC: "signed",
				Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RRsetsByType: map[string]int64{"A": 3}, RecordsByType: map[string]int64{"A": 7}}},
			},
			{
				EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
				ZoneID: "other", ZoneName: "other.example.", Provider: "fixture-dns", Kind: "Native", DNSSEC: "unsigned",
			},
		},
		Audit: []census.AuditCount{
			{EnvironmentID: environmentID, EnvironmentName: "Production", Action: "zone.create", ResourceType: "zone", Status: "succeeded", Count: 4},
			{EnvironmentID: uuid.Nil, EnvironmentName: "unknown", Action: "environment.update", ResourceType: "environment", Status: "failed", Count: 2500},
			{EnvironmentID: uuid.Nil, EnvironmentName: "none", Action: "user.create", ResourceType: "user", Status: "succeeded", Count: 4},
			{EnvironmentID: uuid.Nil, EnvironmentName: "none", Action: "user.create", ResourceType: "user", Status: "failed", Count: 1},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	body := scrape(t, telemetry)
	for _, sample := range []string{
		"# TYPE izena_audit_events gauge",
		"# TYPE izena_census_publisher_epoch gauge",
		"# TYPE izena_census_observed_seconds gauge",
		"# TYPE izena_census_audit_observed_seconds gauge",
		"# TYPE izena_environment_info gauge",
		"# TYPE izena_server_info gauge",
		"# TYPE izena_server_reachable gauge",
		"# TYPE izena_zone_info gauge",
		"# TYPE izena_records gauge",
		"# TYPE izena_zone_coverage gauge",
		"# TYPE izena_server_collected gauge",
		"izena_census_publisher_epoch 5",
		"izena_census_observed_seconds 800",
		"izena_census_audit_observed_seconds 600",
		`izena_audit_events{action="user.create",environment_id="none",environment_name="none",resource_type="user",status="succeeded"} 4`,
		`izena_audit_events{action="user.create",environment_id="none",environment_name="none",resource_type="user",status="failed"} 1`,
	} {
		if count := strings.Count(body, sample+"\n"); count != 1 {
			t.Errorf("got %d matches for %s, want one", count, sample)
		}
	}
	if strings.Contains(body, "izena_zone_inventory_incomplete") || strings.Contains(body, "izena_zones{") {
		t.Error("unexpected duplicate coverage or zone totals")
	}
	for _, want := range []struct{ name, label, also, value string }{
		{"environment_info", `environment_name="Production"`, `environment_id="` + environmentID.String() + `"`, "1"},
		{"zone_coverage", "", "", "0"},
		{"zone_info", `zone_name="example.test."`, `dnssec="signed"`, "1"},
		{"zone_info", `zone_name="other.example."`, `dnssec="unsigned"`, "1"},
		{"records", `model="rrsets"`, `zone_id="zone"`, "3"},
		{"records", `model="records"`, `zone_id="zone"`, "7"},
		{"server_collected", `server_name="primary"`, `environment_name="Production"`, "1"},
		{"server_collected", `server_name="standby"`, `environment_name="Production"`, "0"},
		{"server_reachable", `server_name="primary"`, "", "1"},
		{"server_reachable", `server_name="standby"`, "", "0"},
		{"audit_events", `environment_id="deleted"`, `action="environment.update"`, "2500"},
		{"audit_events", `action="zone.create"`, `environment_id="` + environmentID.String() + `"`, "4"},
	} {
		var n int
		for line := range strings.SplitSeq(body, "\n") {
			if !strings.HasPrefix(line, "izena_"+want.name) || !strings.Contains(line, want.label) {
				continue
			}
			n++
			if !strings.Contains(line, want.also) || !strings.HasSuffix(line, " "+want.value) {
				t.Errorf("unexpected series %s", line)
			}
		}
		if n != 1 {
			t.Errorf("got %d samples for %s %s, want one", n, want.name, want.label)
		}
	}
}

func TestCensusMetricsKeepEveryEnvironmentAndZone(t *testing.T) {
	telemetry := newPrometheusTelemetry(t)
	const series = 2001
	var snapshot census.Snapshot
	for range series {
		id := uuid.New()
		snapshot.Environments = append(snapshot.Environments, census.Environment{ID: id, Name: "Production"})
		snapshot.Audit = append(snapshot.Audit, census.AuditCount{
			EnvironmentID: id, EnvironmentName: "Production", Action: "environment.create",
			ResourceType: "environment", Status: "succeeded", Count: 1,
		})
	}
	environmentID, serverID := snapshot.Environments[0].ID, uuid.New()
	snapshot.Servers = []census.Server{{
		ID: serverID, EnvironmentID: environmentID, EnvironmentName: "Production", Name: "primary",
		Provider: "fixture-dns", TestStatus: "passed", ZonesRead: true,
	}}
	snapshot.Zones = make([]census.Zone, series)
	for index := range series {
		zoneID := "z" + strconv.Itoa(index)
		zoneName := zoneID + ".example."
		snapshot.Zones[index] = census.Zone{
			EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
			ZoneID: zoneID, ZoneName: zoneName, Provider: "fixture-dns", Kind: "Native", DNSSEC: "signed",
			Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RRsetsByType: map[string]int64{"A": 1}}},
		}
	}
	if err := telemetry.RegisterCensus(fixedCensus{snapshot: snapshot}); err != nil {
		t.Fatal(err)
	}
	body := scrape(t, telemetry)
	if strings.Contains(body, "otel_metric_overflow") {
		t.Fatal("census series collapsed into an overflow metric")
	}
	for _, metric := range []string{"izena_environment_info", "izena_audit_events", "izena_zone_info", "izena_records"} {
		if got := strings.Count(body, "\n"+metric+"{"); got != series {
			t.Errorf("%s emitted %d series, want %d", metric, got, series)
		}
	}
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(line, "izena_records{") && !strings.HasSuffix(line, " 1") {
			t.Errorf("unexpected record count: %s", line)
		}
	}
}
