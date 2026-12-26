//go:build integration

package jobs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/observability"
)

func TestMetricPublisherHandover(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	ctx := t.Context()
	a, b := dbtest.Open(t, url, 2), dbtest.Open(t, url, 2)
	key := jobKey(t)
	now := time.Now().UTC()
	env, err := a.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.DeleteEnvironment(ctx, env.ID) }()
	provider := "test-" + uuid.NewString()
	record, err := a.CreateServer(ctx, db.ServerRecord{ID: uuid.New(), Name: "primary", EnvironmentID: env.ID,
		ProviderID: provider, TargetKey: "host", CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.DeleteServer(ctx, env.ID, record.ID) }()
	start := func(pool *db.Pool) (*census.Publisher, *observability.Telemetry) {
		t.Helper()
		telemetry, err := observability.NewTelemetry(ctx, config.TelemetryConfig{Prometheus: config.PrometheusConfig{Enabled: true}}, buildinfo.Info{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = telemetry.Shutdown(context.WithoutCancel(ctx)) })
		publisher := census.NewPublisher(census.NewReports(pool, key))
		if err := telemetry.RegisterCensus(publisher); err != nil {
			t.Fatal(err)
		}
		if err := publisher.Start(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = publisher.Close(context.WithoutCancel(ctx)) })
		return publisher, telemetry
	}
	scrape := func(telemetry *observability.Telemetry) string {
		t.Helper()
		w := httptest.NewRecorder()
		telemetry.MetricsHandler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil))
		return w.Body.String()
	}
	wait := func(telemetry *observability.Telemetry, sample string) {
		t.Helper()
		for until := time.Now().Add(15 * time.Second); time.Now().Before(until); {
			if strings.Contains(scrape(telemetry), sample) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("missing sample: %s", sample)
	}
	const epoch = "\nizena_census_publisher_epoch "
	unknown := uuid.New()
	action := provider + ".update"
	for range 2 {
		if _, err := a.CreateAuditEvent(ctx, db.AuditEventRecord{
			ID: uuid.New(), EnvironmentID: &unknown, ActorID: new(uuid.New()), ActorKind: "user", Action: action, ResourceType: "environment",
			RequestID: uuid.NewString(), Status: "failed", Details: []byte(`{}`), CreatedAt: now, CompletedAt: &now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	first, firstMetrics := start(a)
	sample := `izena_audit_events{action="` + action + `",environment_id="deleted",environment_name="unknown",resource_type="environment",status="failed"} 2` + "\n"
	wait(firstMetrics, sample)
	if strings.Contains(scrape(firstMetrics), unknown.String()) {
		t.Fatal("the shared bucket exposed a deleted environment ID")
	}
	old, _ := first.Snapshot()
	second, secondMetrics := start(b)
	service := &testProvider{t: t}
	// Even a worker without local label collection must satisfy the active
	// installation publisher. Its own job histograms remain process-local.
	queue := New(b, service, census.NewReports(b, key), Config{Providers: []string{provider}, HealthTimeout: time.Second, Metrics: secondMetrics.Metrics()})
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = queue.Close(ctx) }()
	wait(secondMetrics, "izena_job_duration_seconds_count")
	wait(firstMetrics, "izena_zone_info{")
	if strings.Contains(scrape(secondMetrics), epoch) || strings.Contains(scrape(firstMetrics), "izena_job_duration_seconds_count") {
		t.Fatal("duplicate publisher or cross-process worker histogram")
	}
	if err := first.Close(ctx); err != nil {
		t.Fatal(err)
	}
	wait(secondMetrics, "izena_zone_info{")
	wait(secondMetrics, sample)
	current, ok := second.Snapshot()
	if !ok || current.PublisherEpoch <= old.PublisherEpoch || strings.Contains(scrape(firstMetrics), epoch) || service.reads.Load() != 1 {
		t.Fatal("handover repeated inventory or retained obsolete gauges")
	}
}
