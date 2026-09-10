// Package observability owns process health state and safe startup diagnostics.
package observability

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

type StartupCode string

const (
	StartupFailure    StartupCode = "startup_failed"
	StartupConfig     StartupCode = "startup_config_failed"
	StartupDatabase   StartupCode = "startup_database_failed"
	StartupDex        StartupCode = "startup_dex_failed"
	StartupOpenFGA    StartupCode = "startup_openfga_failed"
	StartupConflict   StartupCode = "startup_state_conflict"
	StartupBootstrap  StartupCode = "startup_bootstrap_failed"
	StartupCompletion StartupCode = "startup_completion_inconsistent"
)

// LogStartupFailure emits only the stable diagnostic code. Callers may retain
// the original error for internal control flow, but must not attach it as a
// slog attribute because dependency errors can contain secrets.
func LogStartupFailure(logger *slog.Logger, code StartupCode) {
	if logger == nil {
		logger = slog.Default()
	}
	logger.Error("startup failed", "code", code)
}

// Readiness is safe to share between the application lifecycle and HTTP
// handlers. It starts false and becomes true only after all required startup
// components complete.
type Readiness struct {
	ready atomic.Bool
	check func(context.Context) error
}

func NewReadiness(check ...func(context.Context) error) *Readiness {
	var readinessCheck func(context.Context) error
	if len(check) > 0 {
		readinessCheck = check[0]
	}
	return &Readiness{check: readinessCheck}
}

func (r *Readiness) SetReady() {
	if r != nil {
		r.ready.Store(true)
	}
}

func (r *Readiness) SetNotReady() {
	if r != nil {
		r.ready.Store(false)
	}
}

func (r *Readiness) ReadyContext(ctx context.Context) bool {
	if r == nil || !r.ready.Load() {
		return false
	}
	if r.check == nil {
		return true
	}
	checkContext, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return r.check(checkContext) == nil
}

func (r *Readiness) Handler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		status := http.StatusServiceUnavailable
		state := "not_ready"
		if r.ReadyContext(request.Context()) {
			status = http.StatusOK
			state = "ready"
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		_ = json.NewEncoder(writer).Encode(struct {
			Status string `json:"status"`
		}{Status: state})
	})
}

func LivenessHandler() http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(writer).Encode(struct {
			Status string `json:"status"`
		}{Status: "live"})
	})
}
