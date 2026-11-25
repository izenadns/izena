package authz

import (
	"context"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
)

// DeletePrincipalGrants removes the principal’s grants and group relationships.
func (a *RelationshipAdapter) DeletePrincipalGrants(ctx context.Context, principal Principal) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	filters := []storage.ReadFilter{{User: user}}
	if object, relation := tuple.SplitObjectRelation(user); relation != "" {
		filters = append(filters, storage.ReadFilter{Object: object, Relation: relation})
	}
	var deletes storage.Deletes
	for _, filter := range filters {
		if err := a.walkTuples(ctx, filter, func(key *openfgav1.TupleKey) error {
			deletes = append(deletes, tuple.TupleKeyToTupleKeyWithoutCondition(key))
			return nil
		}); err != nil {
			return err
		}
	}
	return a.changeTuples(ctx, nil, deletes)
}

// DeleteResourceGrants removes the resolved resources' grants in one OpenFGA write.
func (a *RelationshipAdapter) DeleteResourceGrants(ctx context.Context, resources ...Resource) (bool, error) {
	var keys storage.Deletes
	for _, resource := range resources {
		if err := a.walkResourceGrants(ctx, resource, Principal{}, func(key *openfgav1.TupleKey, _ Relationship) {
			keys = append(keys, tuple.TupleKeyToTupleKeyWithoutCondition(key))
		}); err != nil {
			return false, err
		}
	}
	return len(keys) > 0, a.changeTuples(ctx, nil, keys)
}
