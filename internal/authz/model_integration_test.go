//go:build integration

package authz

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestBootstrapPersistsAndReusesModelState(t *testing.T) {
	ctx := t.Context()
	runtime := integrationRuntime(t)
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
	var probes sync.WaitGroup
	for range 8 {
		probes.Go(func() {
			if !runtime.Ready(ctx) {
				t.Error("restarted runtime did not report ready")
			}
		})
	}
	probes.Wait()
	second, err := runtime.Adapter()
	if err != nil {
		t.Fatalf("second Runtime.Adapter() error = %v", err)
	}
	if second.storeID != first.storeID || second.modelID != first.modelID {
		t.Fatalf("second Runtime model state = (%s, %s), want persisted state (%s, %s)", second.storeID, second.modelID, first.storeID, first.modelID)
	}
}

func integrationRuntime(t *testing.T) *Runtime {
	t.Helper()
	databaseURL := db.TestDatabaseURL(t)
	pool := dbtest.Open(t, databaseURL, 4)
	runtime, err := NewRuntime(pool, databaseURL, 20*time.Second, activeTestPrincipals{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	return runtime
}
