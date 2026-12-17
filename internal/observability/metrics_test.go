package observability

import (
	"context"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
)

func newPrometheusTelemetry(t *testing.T) *Telemetry {
	t.Helper()
	clearOTELEnv(t)
	// A low SDK default must not merge distinct series into an overflow sample.
	t.Setenv("OTEL_GO_X_CARDINALITY_LIMIT", "2")
	telemetry, err := NewTelemetry(t.Context(), config.TelemetryConfig{Prometheus: config.PrometheusConfig{Enabled: true}}, testBuild, nil)
	if err != nil {
		t.Fatalf("NewTelemetry() error = %v", err)
	}
	t.Cleanup(func() { _ = telemetry.Shutdown(context.WithoutCancel(t.Context())) })
	return telemetry
}

func scrape(t *testing.T, telemetry *Telemetry) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	telemetry.MetricsHandler().ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", recorder.Code)
	}
	return recorder.Body.String()
}

func TestMetricsExposeDocumentedFamilies(t *testing.T) {
	telemetry := newPrometheusTelemetry(t)
	metrics := telemetry.Metrics()
	ctx := t.Context()
	metrics.SetAuditFinalizationFailures(func() uint64 { return 3 })
	metrics.SetDBPoolStats(func() DBPoolStats { return DBPoolStats{Acquired: 2, Idle: 3} })
	metrics.ObserveHTTP(ctx, http.MethodGet, "http", "/example/{id}", http.StatusOK, 10*time.Millisecond)
	metrics.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", http.StatusOK, "", 20*time.Millisecond)
	metrics.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", http.StatusServiceUnavailable, "503", 20*time.Millisecond)
	metrics.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", 0, "timeout", 20*time.Millisecond)
	metrics.ObserveJob(ctx, "izena_inventory_v1_fixture", 50*time.Millisecond, time.Minute, false)
	metrics.ObserveAuthz(ctx, "system.manage", "allow", 300*time.Microsecond)
	metrics.ObserveJob(ctx, "izena_control_v1", 50*time.Millisecond, time.Second, false)
	metrics.ObserveJob(ctx, "izena_control_v1", -time.Millisecond, time.Second, true)

	body := scrape(t, telemetry)
	for _, sample := range []string{
		`izena_dns_provider_request_duration_seconds_count{http_response_status_code="200",izena_dns_provider_id="fixture-rrsets",izena_dns_provider_operation="list_zones_page"} 1`,
		`izena_dns_provider_request_duration_seconds_count{error_type="503",http_response_status_code="503",izena_dns_provider_id="fixture-rrsets",izena_dns_provider_operation="list_zones_page"} 1`,
		`izena_dns_provider_request_duration_seconds_bucket{error_type="timeout",izena_dns_provider_id="fixture-rrsets",izena_dns_provider_operation="list_zones_page",le="0.025"} 1`,
		`izena_job_wait_duration_seconds_sum{izena_job_queue="izena_inventory_v1_fixture"} 0.05`,
		`izena_job_duration_seconds_sum{izena_job_queue="izena_inventory_v1_fixture"} 60`,
		`izena_audit_finalization_failures_total 3`,
		`db_client_connection_count{db_client_connection_pool_name="izena",db_client_connection_state="used"} 2`,
		`db_client_connection_count{db_client_connection_pool_name="izena",db_client_connection_state="idle"} 3`,
		`http_server_request_duration_seconds_bucket{http_request_method="GET",http_response_status_code="200",http_route="/example/{id}",url_scheme="http",le="0.01"} 1`,
		`izena_authz_check_duration_seconds_bucket{izena_authz_decision="allow",izena_authz_operation="system.manage",le="0.0005"} 1`,
		`izena_job_wait_duration_seconds_sum{izena_job_queue="izena_control_v1"} 0.05`,
		`izena_job_wait_duration_seconds_count{izena_job_queue="izena_control_v1"} 2`,
		`izena_job_duration_seconds_sum{izena_job_queue="izena_control_v1"} 1`,
		`izena_job_duration_seconds_count{error_type="worker_failure",izena_job_queue="izena_control_v1"} 1`,
	} {
		if !strings.Contains(body, sample+"\n") {
			t.Errorf("metrics missing %s", sample)
		}
	}
	for _, unexpected := range []string{"otel_scope_", "_requests_total", "_checks_total", "izena_build_info"} {
		if strings.Contains(body, unexpected) {
			t.Errorf("metrics expose %s", unexpected)
		}
	}
	families := []string{"go_goroutine_count ", "target_info{"}
	if runtime.GOOS == "linux" {
		families = append(families, "process_cpu_time_seconds_total ", "process_memory_usage_bytes ", "process_unix_file_descriptor_count ", "process_uptime_seconds ")
	}
	for _, family := range families {
		if !strings.Contains(body, family) {
			t.Errorf("metrics missing %s", family)
		}
	}
}
