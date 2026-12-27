//go:build integration

package authz

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	fgaStorage "github.com/openfga/openfga/pkg/storage"

	"github.com/izenadns/izena/internal/db"
)

func integrationAdapter(t *testing.T) *RelationshipAdapter {
	t.Helper()
	runtime := integrationRuntime(t)
	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	adapter, err := runtime.Adapter()
	if err != nil {
		t.Fatal(err)
	}
	return adapter
}

// Isolate writes that can outlive a lost COMMIT reply or leave partial grants.
func privateAdapter(t *testing.T) *RelationshipAdapter {
	t.Helper()
	adapter := integrationAdapter(t)
	model, err := bootstrap(t.Context(), adapter, &memoryState{})
	if err != nil {
		t.Fatal(err)
	}
	adapter.modelState = model
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := adapter.server.DeleteStore(ctx, &openfgav1.DeleteStoreRequest{StoreId: model.storeID}); err != nil {
			t.Error(err)
		}
	})
	return adapter
}

// Expire one direction of the socket at a specific point in the transaction.
type queryTimeout struct {
	command    string
	beforeSend bool
}

func (timeout queryTimeout) TraceQueryStart(ctx context.Context, conn *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	command, _, _ := strings.Cut(query.SQL, " ")
	if strings.EqualFold(command, timeout.command) {
		socket := conn.PgConn().Conn()
		if timeout.beforeSend {
			_ = socket.SetWriteDeadline(time.Now())
		} else {
			_ = socket.SetReadDeadline(time.Now())
		}
	}
	return ctx
}

func (queryTimeout) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestPostgreSQLCommitTimeout(t *testing.T) {
	raw := db.PostgreSQLTestURL(t)
	model := privateAdapter(t).modelState
	for _, timeout := range []queryTimeout{
		{command: "begin"},
		{command: "commit", beforeSend: true},
		{command: "commit"},
	} {
		config, err := pgxpool.ParseConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		config.ConnConfig.RuntimeParams["search_path"] = openFGASchema
		config.BeforeConnect = func(_ context.Context, conn *pgx.ConnConfig) error {
			if tracer := conn.Tracer; tracer != nil {
				conn.Tracer = multitracer.New(tracer, timeout)
			} else {
				conn.Tracer = timeout
			}
			return nil
		}
		store, err := openDatastore(t.Context(), config, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := newStorage(store)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(writer.server.Close)
		writer.modelState = model
		err = writer.EnsureGlobalAdministrator(t.Context(), User(uuid.New()))
		wantUnconfirmed := timeout.command == "commit" && !timeout.beforeSend
		if !errors.Is(err, ErrAuthorizationStore) || errors.Is(err, ErrWriteUnconfirmed) != wantUnconfirmed {
			t.Fatalf("timeout %+v, write error = %v", timeout, err)
		}
	}
}

func TestConcurrentAdministrationThroughGroup(t *testing.T) {
	db.PostgreSQLTestURL(t)
	writer, reader := integrationAdapter(t), integrationAdapter(t)
	ctx := t.Context()
	user, local, directory := User(uuid.New()), Group(uuid.New()), Group(uuid.New())
	for _, group := range []Principal{local, directory} {
		if err := writer.EnsureGlobalAdministrator(ctx, group); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := writer.DeletePrincipalGrants(cleanup, group); err != nil {
				t.Error(err)
			}
		})
	}
	// Each check merges the local and directory membership streams. Start
	// more readers than the eight connections in the replica's native pool.
	check := func(want bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				<-start
				role, err := reader.ResourceRole(ctx, user, System(), RelationAdmin)
				if got := role == RelationAdmin; err != nil || got != want {
					t.Errorf("concurrent administrator decision = %t, %v, want %t", got, err, want)
				}
			})
		}
		close(start)
		wg.Wait()
	}
	if err := writer.ReplaceGroupMembers(ctx, local.ID, activeGroupMembers(user)); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := writer.ReplaceGroupMembers(ctx, local.ID, nil); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := writer.ReplaceDirectoryGroupMemberships(ctx, user.ID, []uuid.UUID{directory.ID}); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := writer.ClearDirectoryGroupMemberships(ctx, directory.ID); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestConcurrentItemRolesThroughGroup(t *testing.T) {
	a := privateAdapter(t)
	user, group := User(uuid.New()), Group(uuid.New())
	env := uuid.New()
	item := Item(env, ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/example"})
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
			if role, err := a.ResourceRole(ctx, user, item); err != nil || role != RelationViewer {
				t.Errorf("concurrent role %q, error %v", role, err)
			}
		})
	}
	close(start)
	wg.Wait()
	if err := a.ReplaceGroupMembers(ctx, group.ID, nil); err != nil {
		t.Fatal(err)
	}
	if role, err := a.ResourceRole(ctx, user, item); err != nil || role != "" {
		t.Fatalf("after group removal: role %q, error %v", role, err)
	}
}

func TestAtomicBudgetSupportsMaximumAdministrativeReplacements(t *testing.T) {
	adapter := privateAdapter(t)
	assertInterruptedItemGrantCleanup(t, adapter)
	assertMaximumGroupReplacement(t, adapter)
	assertFullSelectedItemReplacement(t, adapter)
}

func assertMaximumGroupReplacement(t *testing.T, adapter *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	previous, next := make(map[Principal]bool), make(map[Principal]bool)
	for range MaxGroupMembers {
		previous[User(uuid.New())] = true
		next[User(uuid.New())] = true
	}
	group := Group(uuid.New())
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, previous); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplaceGroupMembers(ctx, group.ID, next); err != nil {
		t.Fatal("maximum atomic replacement", err)
	}
	members, err := adapter.ListGroupMembers(ctx, group.ID)
	if err != nil || len(members) != len(next) {
		t.Fatalf("members = %d, error = %v", len(members), err)
	}
	for _, member := range members {
		if !next[member] {
			t.Fatal("old group member survived replacement")
		}
	}
	if err := adapter.DeletePrincipalGrants(ctx, group); err != nil {
		t.Fatal("maximum group cleanup", err)
	}
	if members, err := adapter.ListGroupMembers(ctx, group.ID); err != nil || len(members) != 0 {
		t.Fatalf("after group cleanup members = %d, error = %v", len(members), err)
	}
}

func assertFullSelectedItemReplacement(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	environmentID, parentID := uuid.New(), uuid.New()
	oldTargets, newTargets := make([]ResourceTarget, 100), make([]ResourceTarget, 100)
	for i := range oldTargets {
		oldTargets[i] = ResourceTarget{Parent: testParent(parentID), ItemID: fmt.Sprintf("old-%d/item", i)}
		newTargets[i] = ResourceTarget{Parent: testParent(parentID), ItemID: fmt.Sprintf("new-%d/item", i)}
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), "", RelationViewer, environmentID, nil, oldTargets); err != nil {
		t.Fatal(err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationViewer, RelationViewer, environmentID, oldTargets, newTargets); err != nil {
		t.Fatalf("full item replacement: %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationViewer, RelationViewer, environmentID, newTargets, newTargets); err != nil {
		t.Fatalf("idempotent selected-item replacement: %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationViewer, RelationOperator, environmentID, newTargets, nil); err != nil {
		t.Fatalf("full selected-item to environment replacement: %v", err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader")), RelationOperator, RelationViewer, environmentID, nil, newTargets); err != nil {
		t.Fatalf("environment to full selected-item replacement: %v", err)
	}
	itemGrants, err := a.ListEnvironmentPaths(ctx, User(testID("reader")), environmentID)
	if err != nil || len(itemGrants) != len(newTargets) {
		t.Fatalf("item grants=%d, error=%v, want %d", len(itemGrants), err, len(newTargets))
	}
}

type interruptedItemGrantDeletion struct {
	fgaStorage.OpenFGADatastore
}

func (*interruptedItemGrantDeletion) Close() {} // The original server owns the shared datastore.

func (s *interruptedItemGrantDeletion) Write(ctx context.Context, store string, deletes fgaStorage.Deletes, writes fgaStorage.Writes, opts ...fgaStorage.TupleWriteOption) error {
	if len(deletes) != 0 {
		return ErrAuthorizationStore
	}
	return s.OpenFGADatastore.Write(ctx, store, deletes, writes, opts...)
}

func assertInterruptedItemGrantCleanup(t *testing.T, a *RelationshipAdapter) {
	t.Helper()
	ctx := t.Context()
	environmentID := uuid.New()
	target := ResourceTarget{Parent: testParent(uuid.New()), ItemID: "item/shared"}
	defer func() {
		if _, err := a.DeleteResourceGrants(context.Background(), Item(environmentID, target)); err != nil {
			t.Errorf("clean up item grants: %v", err)
		}
	}()
	condition := itemPathContext("grant_", environmentID, target)
	const total = 2*MaxGroupMembers + 1
	keys := make([]*openfgav1.TupleKey, 0, total)
	for range total {
		keys = append(keys, &openfgav1.TupleKey{
			User: "user:" + uuid.NewString(), Relation: "item_viewer", Object: itemObject(environmentID, target),
			Condition: &openfgav1.RelationshipCondition{Name: "resource_scope", Context: condition},
		})
	}
	if _, err := a.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: a.storeID, AuthorizationModelId: a.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: keys},
	}); err != nil {
		t.Fatal(err)
	}
	interrupted, err := newStorage(&interruptedItemGrantDeletion{OpenFGADatastore: a.datastore})
	if err != nil {
		t.Fatal(err)
	}
	defer interrupted.server.Close()
	failing := *a
	failing.server = interrupted.server
	if _, err := failing.DeleteResourceGrants(ctx, Item(environmentID, target)); !errors.Is(err, ErrAuthorizationStore) {
		t.Fatalf("interrupt item grant cleanup: %v", err)
	}
	grants, err := a.readDirectItemRelationships(ctx, environmentID, "")
	if err != nil || len(grants) != total {
		t.Fatalf("item grants after interruption = %d, %v; want %d", len(grants), err, total)
	}
	if _, err := a.DeleteResourceGrants(ctx, Item(environmentID, target)); err != nil {
		t.Fatalf("retry item grant cleanup: %v", err)
	}
	if grants, err := a.readDirectItemRelationships(ctx, environmentID, ""); err != nil || len(grants) != 0 {
		t.Fatalf("item grants after retry = %d, %v; want zero", len(grants), err)
	}
}
