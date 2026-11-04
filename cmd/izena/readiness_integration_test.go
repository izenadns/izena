//go:build integration

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/pdns"
)

type integrationReadinessProbe struct{}

func (integrationReadinessProbe) Ready(context.Context) (bool, error) { return true, nil }

func TestProductionReadinessTracksDatabaseOutage(t *testing.T) {
	ctx := context.Background()
	p, err := db.NewPool(mainIntegrationDatabaseURL(t), config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("db.NewPool() error = %v", err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("pool.Start() error = %v", err)
	}
	defer func() { _ = p.Close(ctx) }()

	readiness := newDependencyReadiness(p, integrationReadinessProbe{}, integrationReadinessProbe{})
	httpServer := newHTTPServer(&config.Config{}, ctx, httpDependencies{Readiness: readiness})
	readiness.SetReady()

	// A server can be unreachable while the Izena process remains healthy;
	// PowerDNS availability is scoped to server operations, not global health.
	pdnsClient, err := pdns.NewClient(pdns.Config{BaseURL: "http://127.0.0.1:1", Timeout: 10 * time.Millisecond})
	if err != nil {
		t.Fatalf("pdns.NewClient() error = %v", err)
	}
	if _, err := pdnsClient.Do(ctx, http.MethodGet, []string{"servers"}, nil); err == nil {
		t.Fatal("unreachable PowerDNS server unexpectedly succeeded")
	}
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusOK)
	if err := p.Close(ctx); err != nil {
		t.Fatalf("pool.Close() error = %v", err)
	}
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	assertProductionHealthStatus(t, httpServer, "/health/live", http.StatusOK)
}

func assertProductionHealthStatus(t *testing.T, server *http.Server, path string, want int) {
	t.Helper()
	recorder := httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	if recorder.Code != want {
		t.Fatalf("%s status = %d, want %d (%s)", path, recorder.Code, want, recorder.Body.String())
	}
}
