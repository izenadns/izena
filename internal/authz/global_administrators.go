package authz

import (
	"context"
	"slices"
	"sort"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

// IsGlobalAdmin checks the single global administrator relation for directory
// administration. Resource inheritance is defined by the OpenFGA model.
func (a *RelationshipAdapter) IsGlobalAdmin(ctx context.Context, principal Principal) (bool, error) {
	return a.Check(ctx, principal, RelationAdmin, System("global"))
}

// systemContext supplies a resource's structural parent, not an allow decision.
// OpenFGA owns the meaning of that relationship, including administrator access.
func systemContext(resource Resource, object string) *openfgav1.ContextualTupleKeys {
	if resource.Kind == ResourceSystem {
		return nil
	}
	return &openfgav1.ContextualTupleKeys{TupleKeys: []*openfgav1.TupleKey{{User: "system:global", Relation: "system", Object: object}}}
}

func (a *RelationshipAdapter) ListGlobalAdministrators(ctx context.Context) ([]Principal, error) {
	tuples, err := a.readTuples(ctx, "", RelationAdmin, "system:global")
	if err != nil {
		return nil, err
	}
	result := make([]Principal, 0, len(tuples))
	for _, tuple := range tuples {
		key := tuple.GetKey()
		if key == nil || key.GetObject() != "system:global" || key.GetRelation() != string(RelationAdmin) {
			return nil, ErrAuthorizationStore
		}
		principal, err := parsePrincipalTuple(key.GetUser())
		if err != nil {
			return nil, ErrAuthorizationStore
		}
		result = append(result, principal)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].String() < result[j].String() })
	return result, nil
}

func (a *RelationshipAdapter) EnsureGlobalAdministrator(ctx context.Context, principal Principal) error {
	return a.Ensure(ctx, principal, RelationAdmin, System("global"))
}

func (a *RelationshipAdapter) DeleteGlobalAdministrator(ctx context.Context, principal Principal) error {
	admins, err := a.ListGlobalAdministrators(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(admins, principal) {
		return ErrInvalidPrincipal
	}
	if err := a.requireRemainingAdministrator(ctx, admins, principal, Principal{}); err != nil {
		return err
	}
	return a.Delete(ctx, principal, RelationAdmin, System("global"))
}

// ensureGlobalAdminRetainedAfterRemoval checks the effective administrators
// after an identity becomes unavailable, including its memberships in groups.
func (a *RelationshipAdapter) ensureGlobalAdminRetainedAfterRemoval(ctx context.Context, principal Principal) error {
	if principal.Kind != PrincipalUser && principal.Kind != PrincipalGroup && principal.Kind != PrincipalServiceAccount {
		return ErrInvalidPrincipal
	}
	admins, err := a.ListGlobalAdministrators(ctx)
	if err != nil {
		return err
	}
	if principal.Kind != PrincipalUser && !slices.Contains(admins, principal) {
		return nil
	}
	return a.requireRemainingAdministrator(ctx, admins, principal, principal)
}

func (a *RelationshipAdapter) requireRemainingAdministrator(ctx context.Context, admins []Principal, removedGrant, removedMember Principal) error {
	for _, candidate := range admins {
		if candidate == removedGrant {
			continue
		}
		active, err := a.principalEligibleForRetention(ctx, candidate, removedMember)
		if err != nil {
			return err
		}
		if active {
			return nil
		}
	}
	return ErrLastGlobalAdmin
}
