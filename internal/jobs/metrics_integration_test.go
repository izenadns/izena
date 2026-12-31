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
	"github.com/riverqueue/river"

	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/observability"
)

func TestMetricPublisherHandover(t *testing.T) {
	checkPublisherHandover(t, func(_ *db.Pool, env db.EnvironmentRecord) publisherFixture {
		return publisherFixture{
			publisher: func(pool *db.Pool) *census.Publisher { return census.NewPublisher(pool) },
			queue:     func(pool *db.Pool, metrics *observability.Metrics) *db.JobQueue { return New(pool, metrics, 0) },
			sample:    env.Name,
		}
	})
}

type publisherFixture struct {
	publisher func(*db.Pool) *census.Publisher
	queue     func(*db.Pool, *observability.Metrics) *db.JobQueue
	sample    string
}

func checkPublisherHandover(t *testing.T, setup func(*db.Pool, db.EnvironmentRecord) publisherFixture) {
	t.Helper()
	url := db.PostgreSQLTestURL(t)
	ctx := t.Context()
	a, b := dbtest.Open(t, url, 2), dbtest.Open(t, url, 2)
	now := time.Now().UTC()
	env, err := a.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.DeleteEnvironment(context.WithoutCancel(ctx), env.ID) })
	fixture := setup(a, env)
	start := func(pool *db.Pool) (*census.Publisher, *observability.Telemetry) {
		t.Helper()
		telemetry, err := observability.NewTelemetry(ctx, config.TelemetryConfig{Prometheus: config.PrometheusConfig{Enabled: true}}, buildinfo.Info{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = telemetry.Shutdown(context.WithoutCancel(ctx)) })
		publisher := fixture.publisher(pool)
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
	action := "test-" + uuid.NewString() + ".update"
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
	wait(firstMetrics, env.Name)
	old, _ := first.Snapshot()
	second, secondMetrics := start(b)
	// Worker histograms stay local even when a peer publishes stored counts.
	queue := fixture.queue(b, secondMetrics.Metrics())
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = queue.Close(ctx) }()
	if err := b.InTransaction(ctx, func(ctx context.Context) error {
		_, err := queue.Insert(ctx, authenticationArgs{}, river.InsertOpts{Queue: controlQueue, MaxAttempts: 1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wait(secondMetrics, "izena_job_duration_seconds_count")
	wait(firstMetrics, fixture.sample)
	if strings.Contains(scrape(secondMetrics), epoch) || strings.Contains(scrape(firstMetrics), "izena_job_duration_seconds_count") {
		t.Fatal("duplicate publisher or cross-process worker histogram")
	}
	if err := first.Close(ctx); err != nil {
		t.Fatal(err)
	}
	wait(secondMetrics, sample)
	wait(secondMetrics, fixture.sample)
	current, ok := second.Snapshot()
	if !ok || current.PublisherEpoch <= old.PublisherEpoch || strings.Contains(scrape(firstMetrics), epoch) {
		t.Fatal("handover did not advance the epoch or retained obsolete gauges")
	}
}
