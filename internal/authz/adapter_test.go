package authz

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/storage/memory"
)

func TestRelationshipAdapterEnsuresChecksAndDeletesIdempotently(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx := context.Background()
	principal := User(testID("user-1"))
	resource := Environment(uuid.New())

	role, err := adapter.ResourceRole(ctx, principal, resource, RelationViewer)
	if err != nil {
		t.Fatalf("role lookup before grant: %v", err)
	}
	if role != "" {
		t.Fatalf("role before grant = %q, want empty", role)
	}
	for range 2 {
		if err := adapter.ChangeEnvironmentGrant(ctx, principal, "", RelationViewer, resource.EnvironmentID, nil, nil); err != nil {
			t.Fatalf("Ensure() error = %v", err)
		}
	}
	role, err = adapter.ResourceRole(ctx, principal, resource, RelationViewer)
	if err != nil || role != RelationViewer {
		t.Fatalf("role after grant = %q, %v; want viewer", role, err)
	}
	for range 2 {
		if err := adapter.ChangeEnvironmentGrant(ctx, principal, RelationViewer, "", resource.EnvironmentID, nil, nil); err != nil {
			t.Fatalf("Delete() error = %v", err)
		}
	}
	role, err = adapter.ResourceRole(ctx, principal, resource, RelationViewer)
	if err != nil || role != "" {
		t.Fatalf("role after deletion = %q, %v; want empty", role, err)
	}
}

func TestRelationshipAdapterRejectsUnsupportedRelationships(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	tests := []struct {
		name      string
		principal Principal
		relation  Relation
		resource  Resource
		want      error
	}{
		{"empty principal", Principal{}, RelationViewer, Environment(environmentID), ErrInvalidPrincipal},
		{"missing user ID", User(uuid.Nil), RelationViewer, Environment(environmentID), ErrInvalidPrincipal},
		{"unknown principal kind", Principal{ID: uuid.New()}, RelationViewer, Environment(environmentID), ErrInvalidPrincipal},
		{"missing environment", User(testID("user-1")), RelationViewer, Environment(uuid.Nil), ErrInvalidResource},
		{"scoped environment", User(testID("user-1")), RelationViewer, Resource{Kind: ResourceEnvironment, EnvironmentID: environmentID, ResourceTarget: ResourceTarget{Parent: testParent(uuid.New())}}, ErrInvalidResource},
		{"item object", User(testID("user-1")), RelationViewer, Resource{Kind: ResourceItem, ResourceTarget: ResourceTarget{ItemID: "item-1"}}, ErrInvalidResource},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := adapter.ResourceRole(context.Background(), test.principal, test.resource, test.relation)
			if !errors.Is(err, test.want) {
				t.Fatalf("role lookup error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestReadEnvironmentGrantsRejectsMalformedStoredPrincipals(t *testing.T) {
	for _, user := range []string{"user:user 1", "user:*", "user:" + strings.Repeat("a", 129)} {
		t.Run(user, func(t *testing.T) {
			adapter := newTestAdapter(t, activeTestPrincipals{})
			environmentID := uuid.New()
			key := &openfgav1.TupleKey{User: user, Relation: "viewer", Object: "environment:" + environmentID.String()}
			if err := adapter.datastore.Write(t.Context(), adapter.storeID, nil, []*openfgav1.TupleKey{key}); err != nil {
				t.Fatal(err)
			}
			if _, err := adapter.ReadEnvironmentGrants(t.Context(), environmentID, Principal{}); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("ReadEnvironmentGrants() error = %v, want authorization store error", err)
			}
		})
	}
}

func TestAuthorizationUsesExplicitModelAndRespectsRevocation(t *testing.T) {
	ctx := t.Context()
	r := newTestAdapter(t, activeTestPrincipals{})
	observer := &recordingObserver{}
	authorizer, err := NewRequestAuthorizer(r.ResourceRole, activeTestPrincipals{}.AllowsBrowserPrincipal, unavailableTestCredential, observer.ObserveAuthz)
	if err != nil {
		t.Fatal(err)
	}
	id, environmentID := uuid.New(), uuid.New()
	check := func(id uuid.UUID, wantErr error, decision string) {
		t.Helper()
		err := authorizer.RequireGlobalAdministrator(ctx, User(id))
		if !errors.Is(err, wantErr) {
			t.Fatalf("administrator check = %v, want %v", err, wantErr)
		}
		observer.checkAndReset(t, "system.manage", decision)
	}
	if err := r.GrantInitialAccess(ctx, environmentID, []Principal{User(id), User(id)}); !errors.Is(err, ErrInvalidResource) {
		t.Fatalf("duplicate principal in one grant request: %v", err)
	}
	check(id, ErrForbidden, "deny")
	for range 2 {
		if err := r.GrantInitialAccess(ctx, environmentID, []Principal{User(id)}); err != nil {
			t.Fatal(err)
		}
	}
	check(id, nil, "allow")
	check(uuid.New(), ErrForbidden, "deny")
	check(uuid.Nil, ErrForbidden, "deny")

	// Install a newer, incompatible model. Live checks must continue to use
	// exactly the model with which this replica initialized.
	_, err = r.server.WriteAuthorizationModel(ctx, &openfgav1.WriteAuthorizationModelRequest{
		StoreId: r.storeID, SchemaVersion: "1.1", TypeDefinitions: []*openfgav1.TypeDefinition{{Type: "user"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	check(id, nil, "allow")
	_, err = r.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: r.storeID, AuthorizationModelId: r.modelID,
		Deletes: &openfgav1.WriteRequestDeletes{TupleKeys: []*openfgav1.TupleKeyWithoutCondition{{User: "user:" + id.String(), Relation: "admin", Object: "system:global"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	check(id, ErrForbidden, "deny")
	const missingModel = "01J00000000000000000000000"
	r.modelID = missingModel
	err = authorizer.RequireGlobalAdministrator(ctx, User(id))
	if !errors.Is(err, ErrAuthorizationStore) || strings.Contains(err.Error(), missingModel) {
		t.Fatalf("missing model error = %v, want sanitized authorization store error", err)
	}
	observer.checkAndReset(t, "system.manage", "error")
}

func TestAdministratorListRejectsMalformedStoredPrincipals(t *testing.T) {
	for _, user := range []string{"user:user 1", "user:*", "user:" + strings.Repeat("a", 129)} {
		t.Run(user, func(t *testing.T) {
			adapter := newTestAdapter(t, activeTestPrincipals{})
			key := &openfgav1.TupleKey{User: user, Relation: string(RelationAdmin), Object: systemObject}
			if err := adapter.datastore.Write(t.Context(), adapter.storeID, nil, []*openfgav1.TupleKey{key}); err != nil {
				t.Fatal(err)
			}
			if _, err := adapter.ListGlobalAdministrators(t.Context()); !errors.Is(err, ErrAuthorizationStore) {
				t.Fatalf("ListGlobalAdministrators() error = %v, want authorization store error", err)
			}
		})
	}
}

func TestRelationshipAdapterFailsClosedOnCanceledContext(t *testing.T) {
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	role, err := adapter.ResourceRole(ctx, User(uuid.New()), System(), RelationAdmin)
	if role != "" {
		t.Fatalf("role with canceled context = %q, want empty", role)
	}
	if !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("role lookup error = %v, want store + context cancellation", err)
	}
	if _, err := adapter.ReadEnvironmentGrants(ctx, uuid.New(), Principal{}); !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadEnvironmentGrants() error = %v, want store + context cancellation", err)
	}
	if admins, err := adapter.ListGlobalAdministrators(ctx); len(admins) != 0 || !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled administrator list = %v, %v", admins, err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	for _, caller := range []context.Context{ctx, expired} {
		err := adapter.EnsureGlobalAdministrator(caller, User(uuid.New()))
		if !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, caller.Err()) {
			t.Fatalf("administrator write error = %v, want store + %v", err, caller.Err())
		}
	}
	if admins, err := adapter.ListGlobalAdministrators(t.Context()); err != nil || len(admins) != 0 {
		t.Fatalf("administrator count after canceled writes = %d, error = %v", len(admins), err)
	}
}

type cancelAfterWrite struct {
	storage.OpenFGADatastore
	cancel context.CancelFunc
}

func (s cancelAfterWrite) Write(ctx context.Context, store string, deletes storage.Deletes, writes storage.Writes, opts ...storage.TupleWriteOption) error {
	defer s.cancel()
	return s.OpenFGADatastore.Write(ctx, store, deletes, writes, opts...)
}

func TestConfirmedGrantSurvivesCallerCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	adapter := testAdapterWithStorage(t, cancelAfterWrite{memory.New(), cancel}, activeTestPrincipals{})

	target := User(uuid.New())
	if err := adapter.EnsureGlobalAdministrator(ctx, target); err != nil {
		t.Fatalf("confirmed grant reported as a failure: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("caller was still active after the write")
	}
	admins, err := adapter.ListGlobalAdministrators(t.Context())
	if err != nil || len(admins) != 1 || admins[0] != target {
		t.Fatalf("administrators after confirmed write = %v, %v, want [%v]", admins, err, target)
	}
}

type closingDatastore struct {
	storage.OpenFGADatastore
	release chan struct{}
	closed  chan struct{}
}

func (s closingDatastore) Close() {
	<-s.release
	s.OpenFGADatastore.Close()
	close(s.closed)
}

func TestRuntimeCloseBoundsWaitForNativeStorage(t *testing.T) {
	store := closingDatastore{memory.New(), make(chan struct{}), make(chan struct{})}
	adapter, err := newStorage(store)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{}
	runtime.running.Store(adapter)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan error, 1)
	go func() { done <- runtime.Close(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || runtime.running.Load() != nil {
			t.Errorf("Close() = %v, want cancellation and an unpublished adapter", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("canceled close waited for native storage")
	}
	close(store.release)
	select {
	case <-store.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation skipped native storage cleanup")
	}
}
