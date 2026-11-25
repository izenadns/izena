//go:build integration

package authz

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

func TestBootstrapPersistsAndReusesModelState(t *testing.T) {
	ctx := t.Context()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	projectPool := integrationPool(t, databaseURL)

	if err := projectPool.Migrate(ctx); err != nil {
		t.Fatalf("project migrations error = %v", err)
	}
	runtime, err := NewRuntime(projectPool, databaseURL, 20*time.Second, activeTestPrincipals{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	if err := runtime.Start(ctx); err != nil {
		t.Fatalf("first Runtime.Start() error = %v", err)
	}
	first, err := runtime.Adapter()
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if runtime.Ready(ctx) {
		t.Fatal("closed runtime reported ready")
	}
	if err := runtime.Start(ctx); err != nil {
		t.Fatalf("second Runtime.Start() error = %v", err)
	}
	if !runtime.Ready(ctx) {
		t.Fatal("restarted runtime did not report ready")
	}
	second, err := runtime.Adapter()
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
