//go:build integration

package authz

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/locking"
)

func TestAtomicBudgetSupportsMaximumAdministrativeReplacements(t *testing.T) {
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool := integrationPool(t, databaseURL)
	runtime, err := NewRuntime(pool, databaseURL, 20*time.Second, activeTestPrincipals{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var storage *Storage
	if err := pool.WithLock(ctx, locking.MembershipMutationLockKey, func(ctx context.Context) error {
		var err error
		storage, err = runtime.openStorage(ctx, t.Context())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(storage.close)
	state, err := bootstrap(t.Context(), storage, newMemoryState())
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := NewRelationshipAdapter(storage, state, activeTestPrincipals{}, testServerParents(nil).lookup, testEnvironmentExists)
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
