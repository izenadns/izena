package authz

import (
	"context"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
)

// AffectedOwnerEnvironments checks direct global administrator retention and
// finds the departing principal's direct owner grants under the mutation lock.
func (a *RelationshipAdapter) AffectedOwnerEnvironments(ctx context.Context, principal Principal, eligible *bool) ([]uuid.UUID, error) {
	if eligible == nil {
		active, err := a.activity.PrincipalEligibleForRetention(ctx, principal)
		if err != nil || !active {
			return nil, dependencyError(err)
		}
	} else if !*eligible {
		return nil, nil
	}
	user, err := a.checkGlobalAdminRemoval(ctx, principal, false)
	if err != nil {
		return nil, err
	}
	var environments []uuid.UUID
	filter := storage.ReadFilter{Object: "environment:", Relation: string(RelationOwner), User: user}
	err = a.walkTuples(ctx, filter, func(key *openfgav1.TupleKey) error {
		_, value := tuple.SplitObject(key.GetObject())
		id := parseTupleID(value)
		if id == uuid.Nil {
			return ErrAuthorizationStore
		}
		environments = append(environments, id)
		return nil
	})
	return environments, err
}

func (a *RelationshipAdapter) requireDirectSurvivor(ctx context.Context, grants []Principal, removed Principal, denial error) error {
	for _, grant := range grants {
		if grant == removed || grant.Kind == PrincipalGroup {
			continue
		}
		if eligible, err := a.activity.PrincipalEligibleForRetention(ctx, grant); err != nil || eligible {
			return dependencyError(err)
		}
	}
	return denial
}
