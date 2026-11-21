package observability

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/buildinfo"
)

func TestMetricsExposeDocumentedFamilies(t *testing.T) {
	metrics := NewMetrics(buildinfo.Info{Version: "test", Commit: "commit"})
	metrics.SetDBPoolStats(func() DBPoolStats { return DBPoolStats{Acquired: 2, Idle: 3} })
	metrics.ObserveHTTP("/api/v1/environments/{environmentId}/zones/{zoneId}", http.MethodGet, http.StatusOK, 10*time.Millisecond)
	metrics.ObserveDNSProvider("powerdns-authoritative", "GET zones", "2xx", 20*time.Millisecond)
	metrics.ObserveAuthz("environment.view", "allow", time.Millisecond)

	recorder := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", recorder.Code)
	}
	body := recorder.Body.String()
	for _, name := range []string{"izena_build_info", "izena_http_requests_total", "izena_dns_provider_requests_total", "izena_authz_checks_total", "izena_db_pool_acquired_conns", "izena_db_pool_idle_conns"} {
		if !strings.Contains(body, name) {
			t.Errorf("metrics missing %s", name)
		}
	}
}

func TestRequestLoggerMetricsUseStableRouteLabels(t *testing.T) {
	metrics := NewMetrics(buildinfo.Current())
	handler := RequestLogger(slog.New(slog.NewTextHandler(io.Discard, nil)), metrics)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		state := RequestStateFromContext(request.Context())
		state.SetRoute("/api/v1/environments/{environmentId}/zones/{zoneId}")
		if strings.HasSuffix(request.URL.Path, "/a") {
			_, _ = io.WriteString(writer, "ok")
		}
	}))
	for _, path := range []string{"/api/v1/environments/one/zones/a", "/api/v1/environments/two/zones/b"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil))
	}
	recorder := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	body := recorder.Body.String()
	if !strings.Contains(body, `izena_http_requests_total{method="GET",route="/api/v1/environments/{environmentId}/zones/{zoneId}",status_class="2xx"} 2`) {
		t.Fatalf("expected both requests to share one route label: %s", body)
	}
}

func TestMetricsCanBeConstructedMoreThanOnce(t *testing.T) {
	first := NewMetrics(buildinfo.Current())
	second := NewMetrics(buildinfo.Current())
	if first == nil || second == nil {
		t.Fatal("NewMetrics returned nil")
	}
	for index, metrics := range []*Metrics{first, second} {
		recorder := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("registry %d status = %d, want 200", index, recorder.Code)
		}
	}
}
