//go:build integration

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/connectortest"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
)

func TestProductionReadinessTracksRequiredDatastores(t *testing.T) {
	ctx := t.Context()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	p, err := db.NewPool(databaseURL, config.DatabaseConfig{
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

	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := authz.NewRuntime(p, databaseURL, 20*time.Second, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authorization.Close(ctx) }()
	readiness := observability.NewReadiness(func(ctx context.Context) bool { return p.Ping(ctx) == nil }, authorization.Ready)
	httpServer := newHTTPServer(&config.Config{}, ctx, httpDependencies{Readiness: readiness})
	readiness.SetReady()
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	if err := authorization.Start(ctx); err != nil {
		t.Fatal(err)
	}

	// A server can be unreachable while the Izena process remains healthy;
	// Provider availability is scoped to server operations, not global health.
	provider := connectorhost.NewProvider(connectortest.Wasm(t), connectorhost.HTTPOptions{Timeout: 10 * time.Millisecond})
	if err := provider.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(ctx)) })
	client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": "http://127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Probe(ctx); err == nil {
		t.Fatal("unreachable provider unexpectedly succeeded")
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
