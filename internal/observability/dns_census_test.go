package observability

import (
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/server"
)

func TestDNSCensusMetrics(t *testing.T) {
	environmentID, serverID, failedID := uuid.New(), uuid.New(), uuid.New()
	telemetry := newPrometheusTelemetry(t)
	snapshot := census.Snapshot{
		Environments: []census.Environment{{ID: environmentID, Name: "Production"}},
		Inventory: census.Inventory{
			LogicalIncomplete: true,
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
		}}
	if err := telemetry.RegisterCensus(fixedCensus{snapshot: snapshot}); err != nil {
		t.Fatal(err)
	}
	body := scrape(t, telemetry)
	for _, sample := range []string{
		"# TYPE izena_server_info gauge",
		"# TYPE izena_server_reachable gauge",
		"# TYPE izena_zone_info gauge",
		"# TYPE izena_records gauge",
		"# TYPE izena_zone_coverage gauge",
		"# TYPE izena_server_collected gauge",
	} {
		if count := strings.Count(body, sample+"\n"); count != 1 {
			t.Errorf("got %d matches for %s, want one", count, sample)
		}
	}
	if strings.Contains(body, "izena_zone_inventory_incomplete") || strings.Contains(body, "izena_zones{") {
		t.Error("unexpected duplicate coverage or zone totals")
	}
	assertSamples(t, body, []metricSample{
		{"zone_coverage", "", "", "0"},
		{"zone_info", `zone_name="example.test."`, `dnssec="signed"`, "1"},
		{"zone_info", `zone_name="other.example."`, `dnssec="unsigned"`, "1"},
		{"records", `model="rrsets"`, `zone_id="zone"`, "3"},
		{"records", `model="records"`, `zone_id="zone"`, "7"},
		{"server_collected", `server_name="primary"`, `environment_name="Production"`, "1"},
		{"server_collected", `server_name="standby"`, `environment_name="Production"`, "0"},
		{"server_reachable", `server_name="primary"`, "", "1"},
		{"server_reachable", `server_name="standby"`, "", "0"},
	})
}

func TestDNSCensusMetricsKeepEveryZone(t *testing.T) {
	const series = 2001
	var snapshot census.Snapshot
	environmentID, serverID := uuid.New(), uuid.New()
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
	body := checkCensusSeries(t, snapshot, series, "izena_zone_info", "izena_records")
	for line := range strings.SplitSeq(body, "\n") {
		if strings.HasPrefix(line, "izena_records{") && !strings.HasSuffix(line, " 1") {
			t.Errorf("unexpected record count: %s", line)
		}
	}
}
