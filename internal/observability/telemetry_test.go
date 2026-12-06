package observability

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
	"go.opentelemetry.io/otel/trace"
)

var testBuild = buildinfo.Info{Version: "test", Commit: "test"}

func TestErrorHandlerReportsAStableCodeOncePerMinute(t *testing.T) {
	var logs bytes.Buffer
	handler := newErrorHandler(slog.New(slog.NewJSONHandler(&logs, nil)))
	handler.Handle(errors.New("export failed: collector replied with private detail"))
	handler.Handle(errors.New("export failed again"))

	output := logs.String()
	if strings.Count(output, "telemetry_failed") != 1 {
		t.Fatal("expected one throttled error report")
	}
	if strings.Contains(output, "private detail") || strings.Contains(output, "export failed") {
		t.Fatal("error handler logged dependency detail")
	}
}

func TestSDKConfigurationErrorsNeverLogVariableValues(t *testing.T) {
	clearOTELEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "authorization-sentinel-credential")
	var logs bytes.Buffer
	telemetry, err := NewTelemetry(t.Context(), config.TelemetryConfig{
		Traces: config.SignalConfig{Enabled: true, Protocol: "http/protobuf"},
	}, testBuild, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("NewTelemetry() error = %v", err)
	}
	if err := telemetry.Shutdown(t.Context()); err != nil {
		t.Fatalf("telemetry shutdown error = %v", err)
	}

	output := logs.String()
	if strings.Count(output, "telemetry_failed") != 1 || strings.Contains(output, "sentinel-credential") {
		t.Fatal("expected only a stable code for the malformed header")
	}
}

func TestShutdownDoesNotLetOneProviderSpendTheOthersDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	first, second := make(chan struct{}), make(chan struct{})
	flush := func(started, other chan struct{}) func(context.Context) error {
		return func(ctx context.Context) error {
			close(started)
			select {
			case <-other:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	telemetry := &Telemetry{shutdowns: []func(context.Context) error{
		flush(first, second),
		flush(second, first),
	}}

	if err := telemetry.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v, want every provider to flush within the shared deadline", err)
	}
}

func TestDisabledTelemetryDoesNotCollectOrExposeRequests(t *testing.T) {
	telemetry, err := NewTelemetry(t.Context(), config.TelemetryConfig{}, testBuild, nil)
	if err != nil {
		t.Fatal(err)
	}
	if telemetry.Metrics() != nil || telemetry.Tracer() == nil {
		t.Fatal("expected disabled metrics and a no-op tracer")
	}
	handler := telemetry.HTTPMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if trace.SpanContextFromContext(r.Context()).IsValid() {
			t.Error("unexpected active span")
		}
		telemetry.Metrics().ObserveDNSProvider(r.Context(), "fixture-rrsets", "list_zones_page", http.StatusOK, "", time.Millisecond)
		telemetry.Metrics().ObserveAuthz(r.Context(), "system.manage", "allow", time.Millisecond)
		telemetry.MetricsHandler().ServeHTTP(w, r)
	}))
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	if res.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics status = %d, want 404", res.Code)
	}
	if err := telemetry.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
}
