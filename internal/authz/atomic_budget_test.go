package authz

import (
	"fmt"
	"testing"

	"github.com/google/uuid"
)

func TestScopedGrantsRemainManageableBeyondOneThousandTuples(t *testing.T) {
	environmentID := uuid.New()
	a := newTestAdapter(t, activeTestPrincipals{})
	ctx := t.Context()
	parentID := uuid.New()
	targets := make([]ResourceTarget, 100)
	for i := range targets {
		targets[i] = ResourceTarget{Parent: testParent(parentID), ItemID: fmt.Sprintf("item-%d", i)}
	}
	for i := range 11 {
		if err := a.ChangeEnvironmentGrant(ctx, User(testID(fmt.Sprintf("reader-%d", i))), "", RelationViewer, environmentID, nil, targets); err != nil {
			t.Fatal(err)
		}
	}
	grants, err := a.ReadEnvironmentGrants(ctx, environmentID, Principal{})
	if err != nil || len(grants) != 11*len(targets) {
		t.Fatalf("ReadEnvironmentGrants() = %d grants, %v; want all 1100 grants", len(grants), err)
	}
	if err := a.ChangeEnvironmentGrant(ctx, User(testID("reader-0")), RelationViewer, "", environmentID, targets, nil); err != nil {
		t.Fatal(err)
	}
	grants, err = a.ReadEnvironmentGrants(ctx, environmentID, Principal{})
	if err != nil || len(grants) != 10*len(targets) {
		t.Fatalf("remaining scoped grants = %d grants, %v; want 1000 grants", len(grants), err)
	}
}
