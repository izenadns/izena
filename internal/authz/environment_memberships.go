package authz

import (
	"context"
	"slices"
	"strings"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
)

// A present role with no targets is an environment-wide grant.
func (a *RelationshipAdapter) ReadPrincipalEnvironmentGrants(ctx context.Context, principal Principal, environmentID string) (map[Relation][]ZoneTarget, error) {
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	grants, err := a.readEnvironmentGrants(ctx, environmentID, user)
	if err != nil {
		return nil, err
	}
	return grants[principal.Identity()], nil
}

func (a *RelationshipAdapter) ReadEnvironmentGrants(ctx context.Context, environmentID string) (map[Principal]map[Relation][]ZoneTarget, error) {
	return a.readEnvironmentGrants(ctx, environmentID, "")
}

func (a *RelationshipAdapter) readEnvironmentGrants(ctx context.Context, environmentID, user string) (map[Principal]map[Relation][]ZoneTarget, error) {
	if !validIdentifier(environmentID) {
		return nil, ErrInvalidResource
	}
	grants := make(map[Principal]map[Relation][]ZoneTarget)
	serverEnvironments := make(map[string]string)
	collect := func(_ *openfgav1.TupleKey, grant Relationship) error {
		if grant.Resource.Kind == ResourceZone {
			serverID, err := uuid.Parse(grant.ServerID)
			if err != nil || serverID == uuid.Nil || serverID.String() != grant.ServerID {
				return ErrAuthorizationStore
			}
			parent, known := serverEnvironments[grant.ServerID]
			if !known {
				parent, err = a.serverEnvironment(ctx, grant.ServerID)
				if err != nil {
					return err
				}
				serverEnvironments[grant.ServerID] = parent
			}
			if parent == "" {
				// Detach has committed and the OpenFGA cleanup is pending.
				return nil
			}
			if parent != environmentID {
				return ErrAuthorizationStore
			}
		}
		roles := grants[grant.Principal]
		if roles == nil {
			roles = make(map[Relation][]ZoneTarget)
			grants[grant.Principal] = roles
		}
		targets, exists := roles[grant.Relation]
		if grant.Resource.Kind == ResourceEnvironment {
			if exists {
				return ErrAuthorizationStore
			}
			roles[grant.Relation] = nil
			return nil
		}
		if exists && len(targets) == 0 {
			return ErrAuthorizationStore
		}
		roles[grant.Relation] = append(targets, ZoneTarget{ServerID: grant.ServerID, ZoneID: grant.ZoneID})
		return nil
	}
	if err := a.walkEnvironmentMemberships(ctx, environmentID, user, "", collect); err != nil {
		return nil, err
	}
	if err := a.walkDirectZoneRelationships(ctx, environmentID, user, collect); err != nil {
		return nil, err
	}
	for _, roles := range grants {
		for _, targets := range roles {
			slices.SortFunc(targets, CompareZoneTargets)
		}
	}
	return grants, nil
}

// EnsureEnvironmentGrant writes all tuples for a grant atomically.
func (a *RelationshipAdapter) EnsureEnvironmentGrant(ctx context.Context, principal Principal, role Relation, environmentID string, targets []ZoneTarget) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	tuples, err := grantTuples(user, role, environmentID, targets)
	if err != nil {
		return err
	}
	if _, err := a.server.Write(ctx, &openfgav1.WriteRequest{
		StoreId: a.storeID, AuthorizationModelId: a.modelID,
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: tuples, OnDuplicate: "ignore"},
	}); err != nil {
		return dependencyError(err)
	}
	return nil
}

func (a *RelationshipAdapter) DeleteEnvironmentGrant(ctx context.Context, principal Principal, role Relation, environmentID string, targets []ZoneTarget) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	tuples, err := grantTuples(user, role, environmentID, targets)
	if err != nil {
		return err
	}
	return a.deleteRelationshipTuples(ctx, deleteKeys(tuples))
}

func (a *RelationshipAdapter) walkEnvironmentMemberships(ctx context.Context, environmentID, user string, role Relation, visit func(*openfgav1.TupleKey, Relationship) error) error {
	const prefix = "environment:"
	filter := storage.ReadFilter{Object: prefix + environmentID, User: user, Relation: string(role)}
	return a.walkTuples(ctx, filter, func(tuple *openfgav1.Tuple) error {
		key := tuple.GetKey()
		id, environment := strings.CutPrefix(key.GetObject(), prefix)
		relation := Relation(key.GetRelation())
		if !environment || !validIdentifier(id) || (environmentID != "" && id != environmentID) ||
			(user != "" && key.GetUser() != user) || (role != "" && relation != role) || EnvironmentRoleRank(relation) == 0 {
			return ErrAuthorizationStore
		}
		principal, err := parsePrincipalTuple(key.GetUser())
		if err != nil {
			return ErrAuthorizationStore
		}
		return visit(key, Relationship{Principal: principal, Relation: relation, Resource: Environment(id)})
	})
}

func (a *RelationshipAdapter) hasRemainingOwner(ctx context.Context, environmentID string, removed []Principal) (bool, error) {
	if !validIdentifier(environmentID) {
		return false, ErrInvalidResource
	}
	var candidates []Principal
	err := a.walkEnvironmentMemberships(ctx, environmentID, "", RelationOwner, func(_ *openfgav1.TupleKey, membership Relationship) error {
		if !slices.Contains(removed, membership.Principal) {
			candidates = append(candidates, membership.Principal)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	for _, principal := range candidates {
		active, err := a.principalEligibleForRetention(ctx, principal, Principal{})
		if err != nil || active {
			return active, err
		}
	}
	return false, nil
}

// EnsureEnvironmentOwnerRetained checks removal of one direct owner grant.
// Callers hold the mutation lock through the grant change.
func (a *RelationshipAdapter) EnsureEnvironmentOwnerRetained(ctx context.Context, principal Principal, environmentID string) error {
	active, err := a.principalEligibleForRetention(ctx, principal, Principal{})
	if err != nil || !active {
		return err
	}
	return a.requireEnvironmentOwners(ctx, map[string][]Principal{environmentID: {principal}})
}

// ensureEnvironmentOwnersRetainedAfterRemoval checks an identity becoming
// unavailable, including a user's effect on every group that owns an environment.
// Callers hold the mutation lock through the identity change.
func (a *RelationshipAdapter) ensureEnvironmentOwnersRetainedAfterRemoval(ctx context.Context, principal Principal) error {
	active, err := a.principalEligibleForRetention(ctx, principal, Principal{})
	if err != nil || !active {
		return err
	}
	return a.requireOwnersAfterActivePrincipalRemoval(ctx, principal)
}

func (a *RelationshipAdapter) requireOwnersAfterActivePrincipalRemoval(ctx context.Context, principal Principal) error {
	removed := make(map[string][]Principal)
	collect := func(owner Principal) error {
		user, err := owner.tupleValue()
		if err != nil {
			return err
		}
		return a.walkEnvironmentMemberships(ctx, "", user, RelationOwner, func(_ *openfgav1.TupleKey, membership Relationship) error {
			environmentID := membership.Resource.ID
			removed[environmentID] = append(removed[environmentID], owner)
			return nil
		})
	}
	if err := collect(principal); err != nil {
		return err
	}
	if principal.Kind == PrincipalUser {
		groups, err := a.listGroupIDsForUser(ctx, principal.ID)
		if err != nil {
			return err
		}
		for _, groupID := range groups {
			remaining, err := a.principalEligibleForRetention(ctx, Group(groupID), principal)
			if err != nil {
				return err
			}
			if !remaining {
				if err := collect(Group(groupID)); err != nil {
					return err
				}
			}
		}
	}
	return a.requireEnvironmentOwners(ctx, removed)
}

func (a *RelationshipAdapter) requireEnvironmentOwners(ctx context.Context, removed map[string][]Principal) error {
	for environmentID, principals := range removed {
		exists, err := a.environmentExists(ctx, environmentID)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		hasOwner, err := a.hasRemainingOwner(ctx, environmentID, principals)
		if err != nil {
			return err
		}
		if !hasOwner {
			return ErrLastOwner
		}
	}
	return nil
}
