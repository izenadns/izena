package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSPAFallbackReservesPublicServerPaths(t *testing.T) {
	spa := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusTeapot)
	})
	handler := SPAFallback(spa)

	tests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
	}{
		{name: "application route", method: http.MethodGet, path: "/identities", wantStatus: http.StatusTeapot},
		{name: "application deep link", method: http.MethodGet, path: "/missing/example.test", wantStatus: http.StatusTeapot},
		{name: "password change browser route", method: http.MethodGet, path: "/session/password-change", wantStatus: http.StatusTeapot},
		{name: "session ended browser route", method: http.MethodGet, path: "/session/ended", wantStatus: http.StatusTeapot},
		{name: "debug root", method: http.MethodGet, path: "/debug", wantStatus: http.StatusNotFound},
		{name: "api root", method: http.MethodGet, path: "/api/v1", wantStatus: http.StatusNotFound},
		{name: "unknown api route", method: http.MethodGet, path: "/api/v1/not-found", wantStatus: http.StatusNotFound},
		{name: "unknown authentication route", method: http.MethodGet, path: "/auth/not-found", wantStatus: http.StatusNotFound},
		{name: "unknown health route", method: http.MethodGet, path: "/health/not-found", wantStatus: http.StatusNotFound},
		{name: "dex health root", method: http.MethodGet, path: "/healthz", wantStatus: http.StatusNotFound},
		{name: "unknown dex health route", method: http.MethodGet, path: "/healthz/not-found", wantStatus: http.StatusNotFound},
		{name: "metrics", method: http.MethodGet, path: "/metrics", wantStatus: http.StatusNotFound},
		{name: "unknown metrics route", method: http.MethodGet, path: "/metrics/unknown", wantStatus: http.StatusNotFound},
		{name: "oidc discovery", method: http.MethodGet, path: "/.well-known/openid-configuration", wantStatus: http.StatusNotFound},
		{name: "oidc token", method: http.MethodPost, path: "/token", wantStatus: http.StatusNotFound},
		{name: "oidc logout root", method: http.MethodGet, path: "/logout", wantStatus: http.StatusNotFound},
		{name: "unknown oidc logout route", method: http.MethodGet, path: "/logout/not-found", wantStatus: http.StatusNotFound},
		{name: "dex auth asset", method: http.MethodGet, path: "/theme/styles.css", wantStatus: http.StatusNotFound},
		{name: "mutation cannot become a browser route", method: http.MethodPost, path: "/identities", wantStatus: http.StatusNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), test.method, test.path, nil))
			if recorder.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, test.wantStatus)
			}
		})
	}
}
