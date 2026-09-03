package authz

import (
	"context"
	"errors"
	"fmt"
	"testing"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	openfgaserver "github.com/openfga/openfga/pkg/server"
)

type interruptedZoneGrantDeletion struct {
	*openfgaserver.Server
	deleteCalls int
}

func (s *interruptedZoneGrantDeletion) Write(ctx context.Context, request *openfgav1.WriteRequest) (*openfgav1.WriteResponse, error) {
	if request.GetDeletes() != nil {
		s.deleteCalls++
		if s.deleteCalls == 2 {
			return nil, ErrAuthorizationStore
		}
	}
	return s.Server.Write(ctx, request)
}

func assertZoneGrantCleanup(t *testing.T, a *RelationshipAdapter, interrupted bool) {
	t.Helper()
	ctx := t.Context()
	target := ZoneTarget{ServerID: "primary", ZoneID: "shared.example."}
	originalServer := a.server
	defer func() {
		a.server = originalServer
		if err := deleteTestZoneGrants(context.Background(), a, "production", target); err != nil {
			t.Errorf("clean up zone grants: %v", err)
		}
	}()
	condition, err := zoneContext("production", target)
	if err != nil {
		t.Fatal(err)
	}
	for start := 0; start < 2500; start += maxAtomicRelationshipWrites {
		keys := make([]*openfgav1.TupleKey, 0)
		for i := start; i < min(start+maxAtomicRelationshipWrites, 2500); i++ {
			keys = append(keys, &openfgav1.TupleKey{
				User: fmt.Sprintf("user:reader-%d", i), Relation: "zone_viewer", Object: "zone:" + Zone("production", target).ID,
				Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition},
			})
		}
		if _, err := a.server.Write(ctx, &openfgav1.WriteRequest{
			StoreId: a.storeID, AuthorizationModelId: a.modelID,
			Writes: &openfgav1.WriteRequestWrites{TupleKeys: keys},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if interrupted {
		a.server = &interruptedZoneGrantDeletion{Server: a.server.(*openfgaserver.Server)}
	}
	err = deleteTestZoneGrants(ctx, a, "production", target)
	if errors.Is(err, ErrAuthorizationStore) != interrupted || err != nil && !interrupted {
		t.Fatalf("delete 2500 grants: %v", err)
	}
	remaining := 0
	if interrupted {
		remaining = 2500 - maxAtomicRelationshipWrites
	}
	grants, err := a.readDirectZoneRelationships(ctx, "production", "")
	if err != nil || len(grants) != remaining {
		t.Fatalf("remaining zone grants = %d, %v; want %d", len(grants), err, remaining)
	}

}

func deleteTestZoneGrants(ctx context.Context, adapter *RelationshipAdapter, environmentID string, target ZoneTarget) error {
	return adapter.DeleteZoneGrants(ctx, target.ZoneID, ServerRegistration{EnvironmentID: environmentID, ServerID: target.ServerID})
}
