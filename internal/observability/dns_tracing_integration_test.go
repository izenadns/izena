//go:build integration

package observability

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/connector"
	spanpb "go.opentelemetry.io/proto/otlp/trace/v1"

	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/connectortest"
)

func TestDNSProviderMetricsUseConfiguredExporter(t *testing.T) {
	for _, protocol := range []string{"http", "grpc"} {
		t.Run(protocol, func(t *testing.T) {
			var received collectedSignals
			if protocol == "grpc" {
				received.startGRPC(t)
			} else {
				received.startHTTP(t)
			}
			t.Setenv(config.EnvOTELMetricsExporter, "otlp")
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			telemetry, err := NewTelemetry(t.Context(), cfg.Telemetry, testBuild, nil)
			if err != nil {
				t.Fatal(err)
			}
			telemetry.Metrics().ObserveDNSProvider(t.Context(), "fixture-rrsets", "list_zones_page", http.StatusOK, "", time.Millisecond)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := telemetry.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			received.mu.Lock()
			defer received.mu.Unlock()
			for _, resource := range received.metrics.ResourceMetrics {
				for _, scope := range resource.ScopeMetrics {
					for _, metric := range scope.Metrics {
						if metric.Name == "izena.dns_provider.request.duration" {
							return
						}
					}
				}
			}
			t.Fatal("missing provider request duration in metrics export")
		})
	}
}

func TestTracingExportsCorrelatedInboundAndConnectorSpans(t *testing.T) {
	var received collectedSignals
	received.startHTTP(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"Value":{"Items":[]}}`))
	}))
	defer upstream.Close()

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	tracing, err := NewTelemetry(t.Context(), cfg.Telemetry, testBuild, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := connectorhost.NewProvider(connectortest.Wasm(t), connectorhost.HTTPOptions{Tracer: tracing.Tracer()})
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(t.Context())) })
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/zones", nil)
	request.Header.Set("Traceparent", "00-"+incomingTraceID+"-00f067aa0ba902b7-01")
	tracing.HTTPMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := client.ListZonesPage(request.Context(), connector.PageInput{Limit: 25}); err != nil {
			t.Errorf("connector request error = %v", err)
		}
		writer.WriteHeader(http.StatusNoContent)
	}), netip.MustParsePrefix("192.0.2.0/24")).ServeHTTP(httptest.NewRecorder(), request)

	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tracing.Shutdown(shutdownContext); err != nil {
		t.Fatalf("tracing shutdown error = %v", err)
	}
	received.mu.Lock()
	defer received.mu.Unlock()
	var inbound, outbound *spanpb.Span
	for _, resource := range received.traces.ResourceSpans {
		for _, scope := range resource.ScopeSpans {
			for _, span := range scope.Spans {
				if span.Kind == spanpb.Span_SPAN_KIND_SERVER {
					inbound = span
				} else if span.Name == "dns.provider list_zones_page" {
					outbound = span
				}
			}
		}
	}
	assertInboundSpan(t, inbound)
	if hex.EncodeToString(outbound.GetTraceId()) != incomingTraceID || !bytes.Equal(inbound.GetSpanId(), outbound.GetParentSpanId()) {
		t.Fatal("connector span must be a child of the inbound request on the same trace")
	}
}
