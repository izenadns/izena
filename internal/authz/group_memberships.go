package authz

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
)

const MaxGroupMembers = 1000

var ErrDisabledGroupMember = errors.New("group member is disabled")

const directoryMember Relation = "directory_member"

// ListGroupMembers reads manual memberships.
func (a *RelationshipAdapter) ListGroupMembers(ctx context.Context, groupID uuid.UUID) ([]Principal, error) {
	return a.listGroupMembers(ctx, groupID, RelationMember)
}

func (a *RelationshipAdapter) ListDirectoryGroupMembers(ctx context.Context, groupID uuid.UUID) ([]Principal, error) {
	return a.listGroupMembers(ctx, groupID, directoryMember)
}

// ClearDirectoryGroupMemberships removes the memberships of a disconnected source.
func (a *RelationshipAdapter) ClearDirectoryGroupMemberships(ctx context.Context, groupID uuid.UUID) error {
	object := tuple.BuildObject(string(PrincipalGroup), groupID.String())
	var deletes storage.Deletes
	if err := a.walkTuples(ctx, storage.ReadFilter{Object: object, Relation: string(directoryMember)}, func(key *openfgav1.TupleKey) error {
		deletes = append(deletes, tuple.TupleKeyToTupleKeyWithoutCondition(key))
		return nil
	}); err != nil {
		return err
	}
	return a.changeTuples(ctx, nil, deletes)
}

func (a *RelationshipAdapter) listGroupMembers(ctx context.Context, groupID uuid.UUID, relation Relation) ([]Principal, error) {
	if groupID == uuid.Nil {
		return nil, ErrInvalidResource
	}
	return a.listDirectPrincipals(ctx, relation, tuple.BuildObject(string(PrincipalGroup), groupID.String()), PrincipalUser)
}

// ReplaceDirectoryGroupMemberships applies the user's verified directory
// memberships atomically under the login mutation lock.
func (a *RelationshipAdapter) ReplaceDirectoryGroupMemberships(ctx context.Context, userID uuid.UUID, groupIDs []uuid.UUID) error {
	user, err := User(userID).tupleValue()
	if err != nil {
		return err
	}
	additions := make(map[string]*openfgav1.TupleKey, len(groupIDs))
	for _, groupID := range groupIDs {
		if groupID == uuid.Nil {
			return ErrInvalidResource
		}
		object := tuple.BuildObject(string(PrincipalGroup), groupID.String())
		additions[object] = tuple.NewTupleKey(object, string(directoryMember), user)
	}
	var deletes storage.Deletes
	filter := storage.ReadFilter{Object: "group:", Relation: string(directoryMember), User: user}
	if err := a.walkTuples(ctx, filter, func(key *openfgav1.TupleKey) error {
		if object := key.GetObject(); additions[object] != nil {
			delete(additions, object)
		} else {
			deletes = append(deletes, tuple.TupleKeyToTupleKeyWithoutCondition(key))
		}
		return nil
	}); err != nil {
		return err
	}
	return a.changeTuples(ctx, slices.Collect(maps.Values(additions)), deletes)
}

// ReplaceGroupMembers updates OpenFGA atomically under the caller's mutation
// lock. The caller supplies the active status of the desired members.
func (a *RelationshipAdapter) ReplaceGroupMembers(ctx context.Context, groupID uuid.UUID, desired map[Principal]bool) error {
	current, err := a.ListGroupMembers(ctx, groupID)
	if err != nil {
		return err
	}
	object := tuple.BuildObject(string(PrincipalGroup), groupID.String())
	additions := maps.Clone(desired)
	var deletes storage.Deletes
	for _, member := range current {
		if _, keep := additions[member]; keep {
			delete(additions, member)
		} else {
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
	return a.changeTuples(ctx, writes, deletes)
}
