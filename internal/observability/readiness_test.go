package observability

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadinessStartsFalseAndPublishesOnlyState(t *testing.T) {
	readiness := NewReadiness()
	recorder := httptest.NewRecorder()
	readiness.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/ready", nil))
	if recorder.Code != http.StatusServiceUnavailable || !strings.Contains(recorder.Body.String(), `"status":"not_ready"`) {
		t.Fatalf("initial readiness = %d %s, want 503 not_ready", recorder.Code, recorder.Body.String())
	}
	readiness.SetReady()
	recorder = httptest.NewRecorder()
	readiness.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/ready", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"ready"`) {
		t.Fatalf("ready response = %d %s, want 200 ready", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), "password") || strings.Contains(recorder.Body.String(), "database") {
		t.Fatal("readiness response exposed diagnostic details")
	}
}

func TestLivenessIsIndependentOfReadiness(t *testing.T) {
	recorder := httptest.NewRecorder()
	LivenessHandler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/live", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"status":"live"`) {
		t.Fatalf("liveness response = %d %s, want 200 live", recorder.Code, recorder.Body.String())
	}
}

func TestReadinessChecksRequiredDependenciesAfterStartup(t *testing.T) {
	available := false
	readiness := NewReadiness(func(context.Context) error {
		if !available {
			return errors.New("database unavailable")
		}
		return nil
	})
	readiness.SetReady()
	recorder := httptest.NewRecorder()
	readiness.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/ready", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable dependency readiness = %d, want 503", recorder.Code)
	}
	available = true
	recorder = httptest.NewRecorder()
	readiness.Handler().ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/ready", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("available dependency readiness = %d, want 200", recorder.Code)
	}
}
