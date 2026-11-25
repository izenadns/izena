package authz

import (
	"context"

	"github.com/google/uuid"
)

// AffectedOwnerEnvironments checks global administrator retention and returns
// the environment IDs whose ownership includes the departing identity.
// Pass nil to look up eligibility under the caller's mutation lock.
func (a *RelationshipAdapter) AffectedOwnerEnvironments(ctx context.Context, principal Principal, eligible *bool) ([]uuid.UUID, error) {
	user, err := a.checkGlobalAdminRemoval(ctx, principal, false)
	if err != nil {
		return nil, err
	}
	switch {
	case eligible != nil && !*eligible:
		return nil, nil
	case eligible == nil:
		active, err := a.hasEligiblePrincipal(ctx, []Principal{principal}, Principal{}, false, nil)
		if err != nil || !active {
			return nil, err
		}
	}
	// Omitting the contextual system tuple leaves only environment ownership.
	return a.listObjects(ctx, user, string(ResourceEnvironment), RelationOwner)
}

// Group membership in OpenFGA contains users only. A direct grant removal
// leaves the grantee's group memberships usable. The caller can require a
// survivor by supplying the denial to return when none is eligible.
func (a *RelationshipAdapter) hasEligiblePrincipal(ctx context.Context, grants []Principal, removed Principal, removeMemberships bool, noSurvivor error) (bool, error) {
	for _, grant := range grants {
		if removed != (Principal{}) && grant == removed {
			continue
		}
		candidates := []Principal{grant}
		if grant.Kind == PrincipalGroup {
			members, err := a.ListGroupMembers(ctx, grant.ID)
			if err != nil {
				return false, err
			}
			candidates = members
		}
		for _, candidate := range candidates {
			if removeMemberships && candidate == removed {
				continue
			}
			if eligible, err := a.activity.PrincipalEligibleForRetention(ctx, candidate); err != nil || eligible {
				return eligible, err
			}
		}
	}
	return false, noSurvivor
}
