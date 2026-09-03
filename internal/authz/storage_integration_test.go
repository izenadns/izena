//go:build integration

package authz

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db/migrations"
)

func integrationDatabaseURL(t *testing.T) string {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("IZENA_TEST_DATABASE_URL is required")
	}
	return databaseURL
}

func TestPostgresAtomicBudgetSupportsMaximumAdministrativeReplacements(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	pool := integrationPool(t, databaseURL)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var runtime *Storage
	err := pool.WithAdvisoryLock(ctx, migrations.AdvisoryLockKey, func(lockContext context.Context) error {
		var err error
		runtime, err = openPostgresStorage(lockContext, t.Context(), databaseURL, 20*time.Second)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.close)
	state, err := bootstrap(t.Context(), runtime, newMemoryState())
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewRelationshipAdapter(runtime, state, activeTestPrincipals{}, testServerParents(nil).lookup, testEnvironmentExists)
	if err != nil {
		t.Fatal(err)
	}
	assertZoneGrantCleanup(t, adapter, false)
	assertZoneGrantCleanup(t, adapter, true)
	assertMaximumGroupReplacement(t, adapter)
	assertFullSelectedZoneReplacement(t, adapter)
	assertServerCredentialTargets(t, adapter)
	assertScopedDiscoveryUnion(t, adapter)
}
