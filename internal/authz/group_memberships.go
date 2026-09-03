package authz

import (
	"context"
	"errors"
	"sort"
	"strings"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

const maxGroupMembers = 1000

var ErrDisabledGroupMember = errors.New("group member is disabled")

// ListGroupMembers returns the direct user tuples for one global directory
// group. Group membership is authoritative in OpenFGA rather than duplicated
// in PostgreSQL.
func (a *RelationshipAdapter) ListGroupMembers(ctx context.Context, groupID string) ([]Principal, error) {
	if !validIdentifier(groupID) {
		return nil, ErrInvalidResource
	}
	tuples, err := a.readTuples(ctx, "", RelationMember, "group:"+groupID)
	if err != nil {
		return nil, err
	}
	result := make([]Principal, 0, len(tuples))
	for _, tuple := range tuples {
		key := tuple.GetKey()
		if key == nil || key.GetObject() != "group:"+groupID || key.GetRelation() != string(RelationMember) {
			return nil, ErrAuthorizationStore
		}
		principal, parseErr := parsePrincipalTuple(key.GetUser())
		if parseErr != nil || principal.Kind != PrincipalUser {
			return nil, ErrAuthorizationStore
		}
		result = append(result, principal)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

// ReplaceGroupMembers atomically reconciles the direct members of one group.
// The requested users map to their directory activity status, observed under
// the mutation lock. Disabled users may remain members but cannot be added.
func (a *RelationshipAdapter) ReplaceGroupMembers(ctx context.Context, groupID string, desired map[Principal]bool) error {
	if len(desired) > maxGroupMembers {
		return ErrInvalidResource
	}
	current, err := a.ListGroupMembers(ctx, groupID)
	if err != nil {
		return err
	}
	if len(current) > maxGroupMembers {
		return ErrInvalidResource
	}
	object := "group:" + groupID
	currentSet := make(map[Principal]struct{}, len(current))
	for _, member := range current {
		currentSet[member] = struct{}{}
	}
	writes := make([]*openfgav1.TupleKey, 0, len(desired))
	var activeMembers []Principal
	for member, active := range desired {
		if member.Kind != PrincipalUser || member.CredentialID != "" {
			return ErrInvalidPrincipal
		}
		value, err := member.tupleValue()
		if err != nil {
			return err
		}
		if active {
			activeMembers = append(activeMembers, member)
		}
		if _, exists := currentSet[member]; !exists {
			if !active {
				return ErrDisabledGroupMember
			}
			writes = append(writes, &openfgav1.TupleKey{User: value, Relation: string(RelationMember), Object: object})
		}
	}
	deletes := make([]*openfgav1.TupleKeyWithoutCondition, 0, len(current))
	var removed []Principal
	for _, member := range current {
		if _, exists := desired[member]; !exists {
			removed = append(removed, member)
			deletes = append(deletes, &openfgav1.TupleKeyWithoutCondition{User: "user:" + member.ID, Relation: string(RelationMember), Object: object})
		}
	}
	if len(writes) == 0 && len(deletes) == 0 {
		return nil
	}
	if len(removed) != 0 {
		if err := a.retainGroupAdministration(ctx, groupID, activeMembers, removed); err != nil {
			return err
		}
	}
	request := &openfgav1.WriteRequest{StoreId: a.storeID, AuthorizationModelId: a.modelID}
	if len(writes) > 0 {
		request.Writes = &openfgav1.WriteRequestWrites{TupleKeys: writes, OnDuplicate: "ignore"}
	}
	if len(deletes) > 0 {
		request.Deletes = &openfgav1.WriteRequestDeletes{TupleKeys: deletes, OnMissing: "ignore"}
	}
	if _, err := a.server.Write(ctx, request); err != nil {
		return dependencyError(err)
	}
	return nil
}

func (a *RelationshipAdapter) retainGroupAdministration(ctx context.Context, groupID string, remaining, removed []Principal) error {
	retained, err := a.hasEligibleMembers(ctx, remaining, Principal{})
	if err != nil || retained {
		return err
	}
	lost, err := a.hasEligibleMembers(ctx, removed, Principal{})
	if err != nil || !lost {
		return err
	}
	return a.EnsureAdministrationRetainedAfterRemoval(ctx, Group(groupID))
}

// DeleteGroupRelationships removes the group's grants and members after verifying
// that administrators and environment owners will remain. The caller holds the
// directory mutation lock through group deletion.
func (a *RelationshipAdapter) DeleteGroupRelationships(ctx context.Context, groupID string) error {
	principal := Group(groupID)
	if err := a.EnsureAdministrationRetainedAfterRemoval(ctx, principal); err != nil {
		return err
	}
	return a.DeletePrincipalGrants(ctx, principal)
}

// listGroupIDsForUser returns the global directory groups that directly contain
// one user. Group membership is authoritative in OpenFGA rather than
// duplicated in PostgreSQL.
func (a *RelationshipAdapter) listGroupIDsForUser(ctx context.Context, userID string) ([]string, error) {
	principal := User(userID)
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	tuples, err := a.readTuples(ctx, user, RelationMember, "group:")
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(tuples))
	for _, tuple := range tuples {
		key := tuple.GetKey()
		if key == nil || key.GetUser() != user || key.GetRelation() != string(RelationMember) || !strings.HasPrefix(key.GetObject(), "group:") {
			return nil, ErrAuthorizationStore
		}
		groupID := strings.TrimPrefix(key.GetObject(), "group:")
		if !validIdentifier(groupID) {
			return nil, ErrAuthorizationStore
		}
		result = append(result, groupID)
	}
	sort.Strings(result)
	return result, nil
}
