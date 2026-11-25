package authz

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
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
		{"scoped environment", User(testID("user-1")), RelationViewer, Resource{Kind: ResourceEnvironment, EnvironmentID: environmentID, ZoneTarget: ZoneTarget{ServerID: uuid.New()}}, ErrInvalidResource},
		{"zone object", User(testID("user-1")), RelationViewer, Resource{Kind: ResourceZone, ZoneTarget: ZoneTarget{ZoneID: "zone-1"}}, ErrInvalidResource},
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

func TestRelationshipAdapterFailsClosedOnCanceledContext(t *testing.T) {
	environmentID := uuid.New()
	adapter := newTestAdapter(t, activeTestPrincipals{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	role, err := adapter.ResourceRole(ctx, User(testID("user-1")), Environment(environmentID), RelationViewer)
	if role != "" {
		t.Fatalf("role with canceled context = %q, want empty", role)
	}
	if !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("role lookup error = %v, want store + context cancellation", err)
	}
	if _, err := adapter.ReadEnvironmentGrants(ctx, environmentID, Principal{}); !errors.Is(err, ErrAuthorizationStore) || !errors.Is(err, context.Canceled) {
		t.Fatalf("ReadEnvironmentGrants() error = %v, want store + context cancellation", err)
	}
}
