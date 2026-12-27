package authz

import (
	"context"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"

	"github.com/google/uuid"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/storage/memory"
)

func testID(label string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(label))
}

type recordingObserver struct {
	operation string
	decision  string
	duration  time.Duration
	calls     int
}

func (o *recordingObserver) ObserveAuthz(_ context.Context, operation, decision string, duration time.Duration) {
	o.operation, o.decision, o.duration = operation, decision, duration
	o.calls++
}

func (o *recordingObserver) checkAndReset(t *testing.T, operation, decision string) {
	t.Helper()
	if o.calls != 1 || o.operation != operation || o.decision != decision || o.duration < 0 {
		t.Fatalf("authorization observation = %+v, want one %s %s with nonnegative duration", *o, operation, decision)
	}
	*o = recordingObserver{}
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
	return testAdapterWithStorage(t, memory.New(memory.WithMaxTuplesPerWrite(maxEmbeddedRequestItems)), activity)
}

func testAdapterWithStorage(t *testing.T, datastore storage.OpenFGADatastore, activity RelationshipPrincipalActivity) *RelationshipAdapter {
	t.Helper()
	adapter, err := newStorage(datastore)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.server.Close)
	adapter.modelState, err = bootstrap(t.Context(), adapter, &memoryState{})
	if err != nil {
		t.Fatal(err)
	}
	adapter.activity = activity
	return adapter
}

type administratorCredentialActivity struct {
	hasCredential bool
	lookupErr     error
	unavailable   Principal
}

func (a administratorCredentialActivity) PrincipalEligibleForRetention(_ context.Context, principal Principal) (bool, error) {
	if a.lookupErr != nil {
		return false, a.lookupErr
	}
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

func testParent(id uuid.UUID) db.ParentRef {
	return db.ParentRef{Kind: "catalog.primary", ID: id}
}
