package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityHeadersApplyWithoutCORSOrWildcards(t *testing.T) {
	handler := SecurityHeaders("default-src 'self'; script-src 'self' 'sha256-example'; frame-ancestors 'none'", "https://app.example.test")(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/system/version", nil)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	request.Header.Set("Origin", "https://untrusted.example.test")
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if got := recorder.Header().Get(contentSecurityPolicyHeader); got == "" || strings.Contains(got, "*") || strings.Contains(got, "'unsafe-inline'") {
		t.Fatalf("content security policy = %q, want an explicit source policy", got)
	}
	for header, want := range map[string]string{
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cache-Control":                "no-store",
		"Referrer-Policy":              referrerPolicy,
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Strict-Transport-Security":    "max-age=63072000",
	} {
		if got := recorder.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	if got := recorder.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected CORS allowance %q", got)
	}
}

func TestSecurityHeadersSkipHSTSForLocalHTTP(t *testing.T) {
	handler := SecurityHeaders("default-src 'none'", "http://localhost:8080")(http.NotFoundHandler())
	recorder := httptest.NewRecorder()

	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	handler.ServeHTTP(recorder, request)

	if got := recorder.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("HSTS = %q, want omitted for HTTP development", got)
	}
}

func TestIsSameOriginUsesConfiguredPublicOrigin(t *testing.T) {
	tests := []struct {
		name      string
		publicURL string
		headers   http.Header
		want      bool
	}{
		{name: "matching origin", publicURL: "https://app.example.test", headers: http.Header{"Origin": []string{"https://app.example.test"}}, want: true},
		{name: "international host in browser spelling", publicURL: "https://xn--mnich-kva.example.test", headers: http.Header{"Origin": []string{"https://xn--mnich-kva.example.test"}}, want: true},
		{name: "matching referer", publicURL: "https://app.example.test", headers: http.Header{"Referer": []string{"https://app.example.test/identities?tab=groups"}}, want: true},
		{name: "normalizes host and default port", publicURL: "https://APP.example.test:443", headers: http.Header{"Origin": []string{"https://app.example.test"}}, want: true},
		{name: "rejects cross origin", publicURL: "https://app.example.test", headers: http.Header{"Origin": []string{"https://evil.example.test"}}},
		{name: "rejects malformed port", publicURL: "https://app.example.test", headers: http.Header{"Origin": []string{"https://app.example.test:invalid"}}},
		{name: "rejects no browser origin", publicURL: "https://app.example.test"},
		{name: "rejects multiple origins", publicURL: "https://app.example.test", headers: http.Header{"Origin": []string{"https://app.example.test", "https://evil.example.test"}}},
		{name: "rejects invalid configured origin", publicURL: "not-a-url", headers: http.Header{"Origin": []string{"https://app.example.test"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/users/me/password", nil)
			if err != nil {
				t.Fatalf("create request: %v", err)
			}
			request.Header = test.headers
			if got := IsSameOrigin(request, test.publicURL); got != test.want {
				t.Fatalf("IsSameOrigin() = %t, want %t", got, test.want)
			}
		})
	}
}
