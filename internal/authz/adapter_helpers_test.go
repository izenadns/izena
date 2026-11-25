package authz

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func testID(label string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(label))
}

type activeTestPrincipals struct{}

func (activeTestPrincipals) AllowsBrowserPrincipal(context.Context, Principal) bool {
	return true
}

func (activeTestPrincipals) PrincipalEligibleForRetention(context.Context, Principal) (bool, error) {
	return true, nil
}

func newTestAdapter(t *testing.T, activity RelationshipPrincipalActivity) *RelationshipAdapter {
	t.Helper()
	ctx := t.Context()
	adapter, err := newMemoryStorage()
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	t.Cleanup(adapter.server.Close)
	adapter.modelState, err = bootstrap(ctx, adapter, &memoryState{})
	if err != nil {
		t.Fatalf("bootstrap() error = %v", err)
	}
	adapter.activity = activity
	return adapter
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

func (f relationshipActivityFake) PrincipalEligibleForRetention(_ context.Context, principal Principal) (bool, error) {
	active, ok := f[principal]
	if !ok {
		return false, ErrInvalidPrincipal
	}
	return active, nil
}

func activeGroupMembers(members ...Principal) map[Principal]bool {
	result := make(map[Principal]bool, len(members))
	for _, member := range members {
		result[member] = true
	}
	return result
}
