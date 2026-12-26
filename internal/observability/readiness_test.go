package observability

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReadinessRequiresLiveDependenciesAndDropsOnDrain(t *testing.T) {
	ready := true
	probe := NewReadiness(
		func(ctx context.Context) bool { _, bounded := ctx.Deadline(); return bounded },
		func(context.Context) bool { return ready },
	)
	status := func(handler http.Handler, path string, want int, state string) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != want || !maps.Equal(body, map[string]string{"status": state}) {
			t.Fatalf("readiness = %d %s, want %d with only status %q", w.Code, w.Body, want, state)
		}
	}
	status(probe.Handler(), "/health/ready", http.StatusServiceUnavailable, "not_ready")
	status(LivenessHandler(), "/health/live", http.StatusOK, "live")
	probe.SetReady()
	status(probe.Handler(), "/health/ready", http.StatusOK, "ready")
	ready = false
	status(probe.Handler(), "/health/ready", http.StatusServiceUnavailable, "not_ready")
	ready = true
	status(probe.Handler(), "/health/ready", http.StatusOK, "ready")
	probe.SetNotReady()
	status(probe.Handler(), "/health/ready", http.StatusServiceUnavailable, "not_ready")
}

func TestReadinessRejectsStaleDependencySuccess(t *testing.T) {
	var readiness *Readiness
	readiness = NewReadiness(func(context.Context) bool {
		readiness.SetNotReady()
		return true
	})
	readiness.SetReady()
	if readiness.ReadyContext(t.Context()) {
		t.Error("reported ready after drain began during the check")
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	readiness = NewReadiness(func(context.Context) bool {
		cancel()
		return true
	})
	readiness.SetReady()
	if readiness.ReadyContext(ctx) {
		t.Error("reported ready after the probe was canceled")
	}
}
