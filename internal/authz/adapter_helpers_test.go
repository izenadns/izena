package authz

import (
	"context"
	"testing"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

func readTestMemberships(ctx context.Context, adapter *RelationshipAdapter, principal Principal) ([]Relationship, error) {
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	var memberships []Relationship
	err = adapter.walkEnvironmentMemberships(ctx, "", user, "", func(_ *openfgav1.TupleKey, membership Relationship) error {
		memberships = append(memberships, membership)
		return nil
	})
	return memberships, err
}

type activeTestPrincipals struct{}

type testServerParents map[string]string

func (p testServerParents) lookup(_ context.Context, serverID string) (string, error) {
	return p[serverID], nil
}

func useTestServerParents(adapter *RelationshipAdapter) testServerParents {
	parents := make(testServerParents)
	adapter.serverEnvironment = parents.lookup
	return parents
}

func (activeTestPrincipals) PrincipalEnabled(context.Context, Principal) (bool, error) {
	return true, nil
}

func (activeTestPrincipals) PrincipalEligibleForRetention(context.Context, Principal) (bool, error) {
	return true, nil
}

func newTestAdapter(t *testing.T, activity RelationshipPrincipalActivity) (*RelationshipAdapter, func()) {
	t.Helper()
	runtime, err := newMemoryStorage(context.Background())
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	state := newMemoryState()
	modelState, err := bootstrap(context.Background(), runtime, state)
	if err != nil {
		runtime.close()
		t.Fatalf("bootstrap() error = %v", err)
	}
	adapter, err := NewRelationshipAdapter(runtime, modelState, activity, testServerParents(nil).lookup, testEnvironmentExists)
	if err != nil {
		runtime.close()
		t.Fatalf("NewRelationshipAdapter() error = %v", err)
	}
	return adapter, runtime.close
}

type administratorCredentialActivity struct {
	activeTestPrincipals
	hasCredential bool
	unavailable   Principal
}

func (a administratorCredentialActivity) PrincipalEligibleForRetention(_ context.Context, principal Principal) (bool, error) {
	return principal != a.unavailable && (principal.Kind != PrincipalServiceAccount || a.hasCredential), nil
}

type relationshipActivityFake map[Principal]bool

func (f relationshipActivityFake) PrincipalEnabled(_ context.Context, principal Principal) (bool, error) {
	active, ok := f[principal]
	if !ok {
		return false, ErrInvalidPrincipal
	}
	return active, nil
}

func (f relationshipActivityFake) PrincipalEligibleForRetention(ctx context.Context, principal Principal) (bool, error) {
	return f.PrincipalEnabled(ctx, principal)
}

func activeGroupMembers(members ...Principal) map[Principal]bool {
	result := make(map[Principal]bool, len(members))
	for _, member := range members {
		result[member] = true
	}
	return result
}

func testEnvironmentExists(context.Context, string) (bool, error) {
	return true, nil
}
