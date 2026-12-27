package observability

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDNSMetricsExposeProviderHistograms(t *testing.T) {
	telemetry := newPrometheusTelemetry(t)
	metrics := telemetry.Metrics()
	ctx := t.Context()
	var disabled *Metrics
	disabled.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", http.StatusOK, "", time.Millisecond)
	metrics.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", http.StatusOK, "", 20*time.Millisecond)
	metrics.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", http.StatusServiceUnavailable, "503", 20*time.Millisecond)
	metrics.ObserveDNSProvider(ctx, "fixture-rrsets", "list_zones_page", 0, "timeout", 20*time.Millisecond)
	body := scrape(t, telemetry)
	for _, sample := range []string{
		`izena_dns_provider_request_duration_seconds_count{http_response_status_code="200",izena_dns_provider_id="fixture-rrsets",izena_dns_provider_operation="list_zones_page"} 1`,
		`izena_dns_provider_request_duration_seconds_count{error_type="503",http_response_status_code="503",izena_dns_provider_id="fixture-rrsets",izena_dns_provider_operation="list_zones_page"} 1`,
		`izena_dns_provider_request_duration_seconds_bucket{error_type="timeout",izena_dns_provider_id="fixture-rrsets",izena_dns_provider_operation="list_zones_page",le="0.025"} 1`,
	} {
		if !strings.Contains(body, sample+"\n") {
			t.Errorf("metrics missing %s", sample)
		}
	}
}
