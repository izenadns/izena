//go:build integration

package authz

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	fgaStorage "github.com/openfga/openfga/pkg/storage"
)

func integrationAdapter(t *testing.T) *RelationshipAdapter {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool := integrationPool(t, databaseURL)
	runtime, err := NewRuntime(pool, databaseURL, 20*time.Second, activeTestPrincipals{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var adapter *RelationshipAdapter
	if err := pool.Lock(ctx, func(ctx context.Context) error {
		var err error
		adapter, err = runtime.openStorage(ctx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.server.Close)
	adapter.modelState, err = bootstrap(t.Context(), adapter, &memoryState{})
	if err != nil {
		t.Fatal(err)
	}
	adapter.activity = activeTestPrincipals{}
	return adapter
}

func TestConcurrentZoneRolesThroughGroup(t *testing.T) {
	a := integrationAdapter(t)
	user, group := User(uuid.New()), Group(uuid.New())
	env := uuid.New()
	zone := Zone(env, ZoneTarget{ServerID: uuid.New(), ZoneID: "example.org."})
	if err := a.ReplaceGroupMembers(t.Context(), group.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(t.Context(), group, "", RelationViewer, env, nil, nil); err != nil {
		t.Fatal(err)
	}

	// A synchronized wave of readers must make progress even when there
	// are more membership lookups than SQL connections.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			<-start
			if role, err := a.ResourceRole(ctx, user, zone); err != nil || role != RelationViewer {
				t.Errorf("concurrent role %q, error %v", role, err)
			}
		})
	}
	close(start)
	wg.Wait()
	if err := a.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(ctx, user, zone); err != nil || role != "" {
		t.Fatalf("after group removal: role %q, error %v", role, err)
	}
}

func TestAtomicBudgetSupportsMaximumAdministrativeReplacements(t *testing.T) {
	adapter := integrationAdapter(t)
	assertInterruptedZoneGrantCleanup(t, adapter)
	assertMaximumGroupReplacement(t, adapter)
	assertFullSelectedZoneReplacement(t, adapter)
}

func assertMaximumGroupReplacement(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	previous := make([]Principal, MaxGroupMembers)
	next := make([]Principal, MaxGroupMembers)
	for i := range previous {
		previous[i], next[i] = User(testID(fmt.Sprintf("previous-%d", i))), User(testID(fmt.Sprintf("next-%d", i)))
	}
	ctx := t.Context()
	groupID := uuid.New()
	if err := a.ReplaceGroupMembers(ctx, groupID, activeGroupMembers(previous...)); err != nil {
		t.Fatal(err)
	}
	if err := a.ReplaceGroupMembers(ctx, groupID, activeGroupMembers(next...)); err != nil {
		t.Fatalf("maximum atomic replacement: %v", err)
	}
	members, err := a.ListGroupMembers(ctx, groupID)
	if err != nil || len(members) != len(next) {
		t.Fatalf("members=%d, error=%v", len(members), err)
	}
	want := activeGroupMembers(next...)
	for _, member := range members {
		if !want[member] {
			t.Fatal("old group member survived replacement")
		}
	}
}

func assertFullSelectedZoneReplacement(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	environmentID, serverID := uuid.New(), uuid.New()
	oldTargets, newTargets := make([]ZoneTarget, 100), make([]ZoneTarget, 100)
	for i := range oldTargets {
		oldTargets[i] = ZoneTarget{ServerID: serverID, ZoneID: fmt.Sprintf("old-%d.example.", i)}
		newTargets[i] = ZoneTarget{ServerID: serverID, ZoneID: fmt.Sprintf("new-%d.example.", i)}
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), "", RelationViewer, environmentID, nil, oldTargets); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationViewer, RelationViewer, environmentID, oldTargets, newTargets); err != nil {
		t.Fatalf("full zone replacement: %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationViewer, RelationViewer, environmentID, newTargets, newTargets); err != nil {
		t.Fatalf("idempotent selected-zone replacement: %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationViewer, RelationOperator, environmentID, newTargets, nil); err != nil {
		t.Fatalf("full selected-zone to environment replacement: %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationOperator, RelationViewer, environmentID, nil, newTargets); err != nil {
		t.Fatalf("environment to full selected-zone replacement: %v", err)
	}
	zoneGrants, err := a.ListEnvironmentPaths(ctx, User(testID("reader")), environmentID)
	if err != nil || len(zoneGrants) != len(newTargets) {
		t.Fatalf("zone grants=%d, error=%v, want %d", len(zoneGrants), err, len(newTargets))
	}
}

type interruptedZoneGrantDeletion struct {
	fgaStorage.OpenFGADatastore
}

func (*interruptedZoneGrantDeletion) Close() {} // The original server owns the shared datastore.

func (s *interruptedZoneGrantDeletion) Write(ctx context.Context, store string, deletes fgaStorage.Deletes, writes fgaStorage.Writes, opts ...fgaStorage.TupleWriteOption) error {
	if len(deletes) != 0 {
		return ErrAuthorizationStore
	}
	return s.OpenFGADatastore.Write(ctx, store, deletes, writes, opts...)
}

func assertInterruptedZoneGrantCleanup(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	environmentID := uuid.New()
	target := ZoneTarget{ServerID: uuid.New(), ZoneID: "shared.example."}
	defer func() {
		if _, err := a.DeleteResourceGrants(context.Background(), Zone(environmentID, target)); err != nil {
			t.Errorf("clean up zone grants: %v", err)
		}
	}()
	condition := zonePathContext("grant_", environmentID, target)
	const total = 2*MaxGroupMembers + 1
	keys := make([]*openfgav1.TupleKey, 0, total)
	for range total {
		keys = append(keys, &openfgav1.TupleKey{
			User: "user:" + uuid.NewString(), Relation: "zone_viewer", Object: zoneObject(environmentID, target),
			Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
		})
	}
	if _, err := a.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: a.storeID, AuthorizationModelId: a.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: keys},
	}); err != nil {
		t.Fatal(err)
	}
	interrupted, err := newStorage(&interruptedZoneGrantDeletion{OpenFGADatastore: a.datastore})
	if err != nil {
		t.Fatal(err)
	}
	defer interrupted.server.Close()
	failing := *a
	failing.server = interrupted.server
	if _, err := failing.DeleteResourceGrants(ctx, Zone(environmentID, target)); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("interrupt zone grant cleanup: %v", err)
	}
	grants, err := a.readDirectZoneRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != total {
		t.Fatalf("zone grants after interruption = %d, %v; want %d", len(grants), err, total)
	}
	if _, err := a.DeleteResourceGrants(ctx, Zone(environmentID, target)); err != nil {
		t.Fatalf("retry zone grant cleanup: %v", err)
	}
	if grants, err := a.readDirectZoneRelationships(ctx, environmentID, ""); err != nil || len(grants) != 0 {
		t.Fatalf("zone grants after retry = %d, %v; want zero", len(grants), err)
	}
}
