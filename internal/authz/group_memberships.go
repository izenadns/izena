package authz

import (
	"context"
	"errors"
	"maps"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
)

const MaxGroupMembers = 1000

var ErrDisabledGroupMember = errors.New("group member is disabled")

// ListGroupMembers returns direct OpenFGA members sorted by user ID.
func (a *RelationshipAdapter) ListGroupMembers(ctx context.Context, groupID uuid.UUID) ([]Principal, error) {
	if groupID == uuid.Nil {
		return nil, ErrInvalidResource
	}
	return a.listDirectPrincipals(ctx, RelationMember, tuple.BuildObject(string(PrincipalGroup), groupID.String()), PrincipalUser)
}

// ReplaceGroupMembers updates OpenFGA atomically under the caller's mutation
// lock. The caller supplies the eligibility of the desired members.
func (a *RelationshipAdapter) ReplaceGroupMembers(ctx context.Context, groupID uuid.UUID, desired map[Principal]bool, hasUsableMember bool, retain func() error) error {
	if len(desired) > MaxGroupMembers || retain == nil {
		return ErrInvalidResource
	}
	current, err := a.ListGroupMembers(ctx, groupID)
	if err != nil {
		return err
	}
	if len(current) > MaxGroupMembers {
		return ErrInvalidResource
	}
	object := tuple.BuildObject(string(PrincipalGroup), groupID.String())
	additions := maps.Clone(desired)
	var deletes storage.Deletes
	var removed []Principal
	for _, member := range current {
		if _, keep := additions[member]; keep {
			delete(additions, member)
		} else {
			removed = append(removed, member)
			deletes = append(deletes, &openfgav1.TupleKeyWithoutCondition{Object: object, Relation: string(RelationMember), User: tuple.BuildObject(string(PrincipalUser), member.ID.String())})
		}
	}
	writes := make([]*openfgav1.TupleKey, 0, len(additions))
	for member, active := range additions {
		if member.Kind != PrincipalUser || member.CredentialID != uuid.Nil || member.ID == uuid.Nil {
			return ErrInvalidPrincipal
		}
		if !active {
			return ErrDisabledGroupMember
		}
		writes = append(writes, tuple.NewTupleKey(object, string(RelationMember), tuple.BuildObject(string(PrincipalUser), member.ID.String())))
	}
	if !hasUsableMember && len(removed) != 0 {
		usable, err := a.hasEligiblePrincipal(ctx, removed, Principal{}, false, nil)
		if err == nil && usable {
			err = retain()
		}
		if err != nil {
			return err
		}
	}
	return a.changeTuples(ctx, writes, deletes)
}
