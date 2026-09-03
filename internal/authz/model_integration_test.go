//go:build integration

package authz

import (
	"context"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
)

func TestPostgresBootstrapPersistsAndReusesModelState(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	projectPool := integrationPool(t, databaseURL)

	runner := migrations.NewRunnerWithTimeout(projectPool, 20*time.Second)
	if err := runner.Run(context.Background()); err != nil {
		t.Fatalf("project migrations error = %v", err)
	}
	firstRuntime, err := NewRuntime(projectPool, databaseURL, 20*time.Second, activeTestPrincipals{})
	if err != nil {
		t.Fatalf("first NewRuntime() error = %v", err)
	}
	if err := firstRuntime.Start(t.Context()); err != nil {
		t.Fatalf("first Runtime.Start() error = %v", err)
	}
	first, err := firstRuntime.Adapter()
	if err != nil {
		_ = firstRuntime.Close(t.Context())
		t.Fatalf("first Runtime.Adapter() error = %v", err)
	}
	if err := firstRuntime.Close(t.Context()); err != nil {
		t.Fatalf("first Runtime.Close() error = %v", err)
	}

	secondRuntime, err := NewRuntime(projectPool, databaseURL, 20*time.Second, activeTestPrincipals{})
	if err != nil {
		t.Fatalf("second NewRuntime() error = %v", err)
	}
	t.Cleanup(func() { _ = secondRuntime.Close(context.Background()) })
	if err := secondRuntime.Start(t.Context()); err != nil {
		t.Fatalf("second Runtime.Start() error = %v", err)
	}
	second, err := secondRuntime.Adapter()
	if err != nil {
		t.Fatalf("second Runtime.Adapter() error = %v", err)
	}
	if second.storeID != first.storeID || second.modelID != first.modelID {
		t.Fatalf("second Runtime model state = (%s, %s), want persisted state (%s, %s)", second.storeID, second.modelID, first.storeID, first.modelID)
	}
}

func integrationPool(t *testing.T, databaseURL string) *db.Pool {
	t.Helper()
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	return pool
}
