package observability

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/census"
)

type fixedCensus struct{ snapshot census.Snapshot }

func (c fixedCensus) Snapshot() (census.Snapshot, bool) { return c.snapshot, true }

func TestCensusMetricsPublishTheSnapshot(t *testing.T) {
	environmentID := uuid.New()
	telemetry := newPrometheusTelemetry(t)
	err := telemetry.RegisterCensus(fixedCensus{snapshot: census.Snapshot{
		PublisherEpoch: 5, AsOf: time.Unix(800, 0), AuditAsOf: time.Unix(600, 0),
		Environments: []census.Environment{{ID: environmentID, Name: "Production"}},
		Audit: []census.AuditCount{
			{EnvironmentID: environmentID, EnvironmentName: "Production", Action: "environment.create", ResourceType: "environment", Status: "succeeded", Count: 4},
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
	assertSamples(t, body, []metricSample{
		{"environment_info", `environment_name="Production"`, `environment_id="` + environmentID.String() + `"`, "1"},
		{"audit_events", `environment_id="deleted"`, `action="environment.update"`, "2500"},
		{"audit_events", `action="environment.create"`, `environment_id="` + environmentID.String() + `"`, "4"},
	})
}

type metricSample struct{ name, label, also, value string }

func assertSamples(t *testing.T, body string, wants []metricSample) {
	t.Helper()
	for _, want := range wants {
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

func TestCensusMetricsKeepEveryEnvironment(t *testing.T) {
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
	checkCensusSeries(t, snapshot, series, "izena_environment_info", "izena_audit_events")
}

func checkCensusSeries(t *testing.T, snapshot census.Snapshot, series int, metrics ...string) string {
	t.Helper()
	telemetry := newPrometheusTelemetry(t)
	if err := telemetry.RegisterCensus(fixedCensus{snapshot: snapshot}); err != nil {
		t.Fatal(err)
	}
	body := scrape(t, telemetry)
	if strings.Contains(body, "otel_metric_overflow") {
		t.Fatal("census series collapsed into an overflow metric")
	}
	for _, metric := range metrics {
		if got := strings.Count(body, "\n"+metric+"{"); got != series {
			t.Errorf("%s emitted %d series, want %d", metric, got, series)
		}
	}
	return body
}
