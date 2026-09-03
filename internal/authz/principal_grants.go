package authz

import (
	"context"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
)

// DeletePrincipalGrants removes the principal’s grants and group relationships.
func (a *RelationshipAdapter) DeletePrincipalGrants(ctx context.Context, principal Principal) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	filters := []storage.ReadFilter{{User: user}}
	if principal.Kind == PrincipalGroup {
		filters = append(filters, storage.ReadFilter{Object: "group:" + principal.ID, Relation: string(RelationMember)})
	}
	var deletes []*openfgav1.TupleKeyWithoutCondition
	for _, filter := range filters {
		err := a.walkTuples(ctx, filter, func(tuple *openfgav1.Tuple) error {
			key := tuple.GetKey()
			if key == nil || (filter.User != "" && key.GetUser() != filter.User) ||
				(filter.Object != "" && (key.GetObject() != filter.Object || key.GetRelation() != filter.Relation)) {
				return ErrAuthorizationStore
			}
			deletes = append(deletes, &openfgav1.TupleKeyWithoutCondition{
				User: key.GetUser(), Relation: key.GetRelation(), Object: key.GetObject(),
			})
			return nil
		})
		if err != nil {
			return err
		}
	}
	return a.deleteRelationshipTuples(ctx, deletes)
}

// DeleteEnvironmentGrants removes the grants for an absent environment.
func (a *RelationshipAdapter) DeleteEnvironmentGrants(ctx context.Context, environmentID string) (bool, error) {
	if !validIdentifier(environmentID) {
		return false, ErrInvalidResource
	}
	var keys []*openfgav1.TupleKey
	collect := func(key *openfgav1.TupleKey, _ Relationship) error {
		keys = append(keys, key)
		return nil
	}
	if err := a.walkEnvironmentMemberships(ctx, environmentID, "", "", collect); err != nil {
		return false, err
	}
	if err := a.walkDirectZoneRelationships(ctx, environmentID, "", collect); err != nil {
		return false, err
	}
	return len(keys) > 0, a.deleteRelationshipTuples(ctx, deleteKeys(keys))
}

func deleteKeys(tuples []*openfgav1.TupleKey) []*openfgav1.TupleKeyWithoutCondition {
	deletes := make([]*openfgav1.TupleKeyWithoutCondition, 0, len(tuples))
	for _, tuple := range tuples {
		deletes = append(deletes, &openfgav1.TupleKeyWithoutCondition{User: tuple.User, Relation: tuple.Relation, Object: tuple.Object})
	}
	return deletes
}
