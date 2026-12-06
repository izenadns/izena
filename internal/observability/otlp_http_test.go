package observability

import (
	"net/http"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
)

func TestOTLPHTTPClientKeepsValidatedTimeoutAndCertificate(t *testing.T) {
	collector := newOTLPHTTPCollector(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Setenv(config.EnvOTELExporterOTLPTimeout, "10000")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "1500")

	loaded, err := config.Load()
	if err != nil {
		t.Fatalf("config.Load() error = %v", err)
	}
	client := otlpHTTPClient(loaded.Telemetry.Traces)
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy == nil || client.Timeout != 1500*time.Millisecond {
		t.Fatalf("invalid transport %T or timeout %s", client.Transport, client.Timeout)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, collector.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("collector returned %s", response.Status)
	}
}
