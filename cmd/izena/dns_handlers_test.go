package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/providerlimit"
)

func TestDNSRejectionsIncludeProviderDiagnostic(t *testing.T) {
	for _, test := range []struct {
		name     string
		response func(error) error
	}{
		{"list zones", listZonesError},
		{"get zone", getZoneError},
		{"get DNSSEC", getDNSSECError},
		{"create zone", createZoneError},
		{"update zone", updateZoneError},
		{"delete zone", deleteZoneError},
		{"update DNSSEC", updateDNSSECError},
		{"replace RRset", replaceRRsetError},
		{"delete RRset", deleteRRsetError},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := errors.Join(dns.ErrZoneValidation, &connector.Error{Kind: connector.ErrValidation, Detail: "Provider validation explanation"})
			body := handlerProblem(t, test.response(err))
			if body.Status != 422 || !strings.Contains(body.Detail, "Provider validation explanation") {
				t.Fatalf("rejection response = %+v, want 422 with upstream explanation", body)
			}
			if strings.Contains(test.name, "DNSSEC") && body.Code != "dnssec_rejected" {
				t.Fatalf("validation rejection code = %q, want dnssec_rejected", body.Code)
			}
		})
	}
	status, _, detail := actionProblem(errors.Join(dns.ErrZoneValidation, &connector.Error{Kind: connector.ErrValidation, Detail: "Provider action explanation"}))
	if status != 422 || !strings.Contains(detail, "Provider action explanation") {
		t.Fatalf("action rejection = %d %q, want upstream explanation", status, detail)
	}
}

func TestMemberPatchSizeLimit(t *testing.T) {
	h := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{MaxRequestBodyBytes: 32}}, t.Context(), httpDependencies{}).Handler
	const path = "/api/v1/environments/b3597375-dc60-42c4-9720-4b580469f76f/servers/3cd557b9-7db4-4dcf-854b-ed86c7b24df7/zones/example.test./rrsets"
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, path, strings.NewReader(`{"base":{"name":"www.example.test."},"changes":[]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Izena-Expected-Version", strings.Repeat("A", 43))
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	if out.Code != 413 {
		t.Fatalf("oversized member patch returned %d", out.Code)
	}
}

func TestDNSDeferralReportsWhetherTheWriteWasSent(t *testing.T) {
	busy := &providerlimit.Deferred{RetryAfter: 1500 * time.Millisecond}
	for _, tt := range []struct {
		err         error
		status      int
		code, retry string
	}{
		{busy, 503, "provider_busy", "2"},
		{&providerlimit.Deferred{Upstream: true, RetryAfter: time.Minute}, 429, "provider_rate_limited", "60"},
		{errors.Join(dns.ErrZoneMutationUncertain, busy), 502, "dns_provider_outcome_unknown", ""},
	} {
		out := httptest.NewRecorder()
		httpserver.WriteError(out, httptest.NewRequestWithContext(t.Context(), http.MethodPut, "/", nil), replaceRRsetError(tt.err))
		if out.Code != tt.status || out.Header().Get("Retry-After") != tt.retry || !strings.Contains(out.Body.String(), tt.code) {
			t.Fatalf("got %d %v %s", out.Code, out.Header(), out.Body.String())
		}
	}
}
