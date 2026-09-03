package authz

import "context"

// EnsureAdministrationRetainedAfterRemoval checks the authority an identity
// would take away if it became unavailable. Callers hold the mutation lock.
func (a *RelationshipAdapter) EnsureAdministrationRetainedAfterRemoval(ctx context.Context, principal Principal) error {
	if err := a.ensureGlobalAdminRetainedAfterRemoval(ctx, principal); err != nil {
		return err
	}
	return a.ensureEnvironmentOwnersRetainedAfterRemoval(ctx, principal)
}

func (a *RelationshipAdapter) principalEligibleForRetention(ctx context.Context, principal, removedMember Principal) (bool, error) {
	if principal.Kind != PrincipalGroup {
		return a.activity.PrincipalEligibleForRetention(ctx, principal)
	}
	members, err := a.ListGroupMembers(ctx, principal.ID)
	if err != nil {
		return false, err
	}
	return a.hasEligibleMembers(ctx, members, removedMember)
}

func (a *RelationshipAdapter) hasEligibleMembers(ctx context.Context, members []Principal, removedMember Principal) (bool, error) {
	for _, member := range members {
		if member == removedMember {
			continue
		}
		eligible, err := a.activity.PrincipalEligibleForRetention(ctx, member)
		if err != nil || eligible {
			return eligible, err
		}
	}
	return false, nil
}
