package observability

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
)

type fixedCensus struct{ snapshot census.Snapshot }

func (c fixedCensus) Snapshot() (census.Snapshot, bool) { return c.snapshot, true }

func TestCensusMetricsPublishTheSnapshot(t *testing.T) {
	environmentID, serverID, failedID := uuid.New(), uuid.New(), uuid.New()
	telemetry := newPrometheusTelemetry(t)
	err := telemetry.RegisterCensus(fixedCensus{snapshot: census.Snapshot{
		PublisherEpoch: 5, AsOf: time.Now(), AuditAsOf: time.Now(),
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
			},
			{
				EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
				ZoneID: "other", ZoneName: "other.example.", Provider: "fixture-dns", Kind: "Native", DNSSEC: "unsigned",
			},
		},
		Records: []census.RecordCount{
			{
				EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
				ZoneID: "zone", ZoneName: "example.test.", Provider: "fixture-dns", Model: "rrsets", Type: "A", Count: 3,
			},
			{
				EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
				ZoneID: "zone", ZoneName: "example.test.", Provider: "fixture-dns", Model: "records", Type: "A", Count: 7,
			},
		},
		Audit: []census.AuditCount{
			{EnvironmentID: environmentID, EnvironmentName: "Production", Action: "zone.create", ResourceType: "zone", Status: "succeeded", Count: 4},
			{EnvironmentID: uuid.Nil, EnvironmentName: "unknown", Action: "environment.update", ResourceType: "environment", Status: "failed", Count: 2500},
			{EnvironmentID: uuid.Nil, EnvironmentName: "none", Action: "user.create", ResourceType: "user", Status: "succeeded", Count: 1},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	body := scrape(t, telemetry)
	for _, name := range []string{
		"izena_environment_info", "izena_server_info", "izena_server_reachable", "izena_zone_info", "izena_records",
		"izena_server_collected", "izena_audit_events", "izena_census_publisher_epoch", "izena_census_observed", "izena_census_audit_observed",
	} {
		if !strings.Contains(body, name) {
			t.Errorf("scrape missing %s\n%s", name, body)
		}
	}
	for _, name := range []string{"izena_zone_info", "izena_records", "izena_audit_events", "izena_server_reachable", "izena_server_collected"} {
		if !strings.Contains(body, "# TYPE "+name+" gauge") {
			t.Errorf("%s is not a gauge\n%s", name, body)
		}
	}
	for _, label := range []string{
		`environment_name="Production"`, `server_name="primary"`, `zone_name="example.test."`, `zone_id="zone"`, `dnssec="signed"`,
		`environment_id="deleted"`, `environment_id="none"`,
	} {
		if !strings.Contains(body, label) {
			t.Errorf("scrape missing %s\n%s", label, body)
		}
	}
	var zones, reachable, down, complete, partial, rrsetSeries, recordSeries int
	for _, line := range strings.Split(body, "\n") {
		switch {
		case strings.Contains(line, "izena_zone_inventory_incomplete"):
			t.Errorf("old incomplete series = %s", line)
		case strings.HasPrefix(line, "izena_zones{"):
			t.Errorf("zone count series = %s", line)
		case strings.HasPrefix(line, "izena_records{") && strings.Contains(line, `model="rrsets"`):
			rrsetSeries++
			if !strings.HasSuffix(line, " 3") {
				t.Errorf("rrsets series = %s", line)
			}
		case strings.HasPrefix(line, "izena_records{") && strings.Contains(line, `model="records"`):
			recordSeries++
			if !strings.HasSuffix(line, " 7") {
				t.Errorf("records series = %s", line)
			}
		case strings.HasPrefix(line, "izena_server_collected{") && strings.Contains(line, `server_name="primary"`):
			complete++
			if !strings.HasSuffix(line, " 1") {
				t.Errorf("complete series = %s", line)
			}
		case strings.HasPrefix(line, "izena_server_collected{") && strings.Contains(line, `server_name="standby"`):
			partial++
			if !strings.HasSuffix(line, " 0") {
				t.Errorf("incomplete series = %s", line)
			}
		case strings.HasPrefix(line, "izena_zone_info{"):
			zones++
			if !strings.Contains(line, "zone_name=") || !strings.Contains(line, "dnssec=") || !strings.HasSuffix(line, " 1") {
				t.Errorf("zone series = %s", line)
			}
		case strings.HasPrefix(line, "izena_server_reachable{") && strings.Contains(line, `server_name="primary"`):
			reachable++
			if !strings.HasSuffix(line, " 1") {
				t.Errorf("reachable series = %s", line)
			}
		case strings.HasPrefix(line, "izena_server_reachable{") && strings.Contains(line, `server_name="standby"`):
			down++
			if !strings.HasSuffix(line, " 0") {
				t.Errorf("unreachable series = %s", line)
			}
		}
	}
	if zones != 2 || reachable != 1 || down != 1 || complete != 1 || partial != 1 || rrsetSeries != 1 || recordSeries != 1 {
		t.Errorf("zones=%d reachable=%d down=%d complete=%d partial=%d rrsetSeries=%d recordSeries=%d\n%s", zones, reachable, down, complete, partial, rrsetSeries, recordSeries, body)
	}
}

func TestCensusMetricsKeepEveryZone(t *testing.T) {
	clearOTELEnv(t)
	t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "2")
	telemetry, err := NewTelemetry(context.Background(), config.TelemetryConfig{
		Prometheus: config.PrometheusConfig{Enabled: true},
	}, testBuild, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = telemetry.Shutdown(context.Background()) })

	const series = 2001
	environmentID, serverID := uuid.New(), uuid.New()
	zones := make([]census.Zone, series)
	records := make([]census.RecordCount, series)
	for index := range series {
		zoneID := "z" + strconv.Itoa(index)
		zoneName := zoneID + ".example."
		zones[index] = census.Zone{
			EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
			ZoneID: zoneID, ZoneName: zoneName, Provider: "fixture-dns", Kind: "Native", DNSSEC: "signed",
		}
		records[index] = census.RecordCount{
			EnvironmentID: environmentID, EnvironmentName: "Production", ServerID: serverID, ServerName: "primary",
			ZoneID: zoneID, ZoneName: zoneName, Provider: "fixture-dns", Model: "rrsets", Type: "A", Count: 1,
		}
	}
	if err := telemetry.RegisterCensus(fixedCensus{snapshot: census.Snapshot{
		Environments: []census.Environment{{ID: environmentID, Name: "Production"}},
		Servers: []census.Server{{
			ID: serverID, EnvironmentID: environmentID, EnvironmentName: "Production", Name: "primary",
			Provider: "fixture-dns", TestStatus: "passed", ZonesRead: true,
		}},
		Zones: zones, Records: records,
	}}); err != nil {
		t.Fatal(err)
	}

	var zoneSeries, recordSeries, recordSum int
	for _, line := range strings.Split(scrape(t, telemetry), "\n") {
		if strings.Contains(line, "otel_metric_overflow") {
			t.Fatalf("overflow series = %s", line)
		}
		switch {
		case strings.HasPrefix(line, "izena_zone_info{"):
			zoneSeries++
		case strings.HasPrefix(line, "izena_records{"):
			recordSeries++
			value, err := strconv.Atoi(line[strings.LastIndex(line, " ")+1:])
			if err != nil {
				t.Fatalf("record series %s: %v", line, err)
			}
			recordSum += value
		}
	}
	if zoneSeries != series || recordSeries != series || recordSum != series {
		t.Fatalf("zones=%d records=%d recordSum=%d, want %d", zoneSeries, recordSeries, recordSum, series)
	}
}
