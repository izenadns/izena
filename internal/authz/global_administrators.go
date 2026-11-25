package authz

import (
	"context"
	"slices"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/tuple"
)

func (a *RelationshipAdapter) ListGlobalAdministrators(ctx context.Context) ([]Principal, error) {
	return a.listDirectPrincipals(ctx, RelationAdmin, systemObject, "")
}

func (a *RelationshipAdapter) EnsureGlobalAdministrator(ctx context.Context, principal Principal) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	return a.changeTuples(ctx, []*openfgav1.TupleKey{tuple.NewTupleKey(systemObject, string(RelationAdmin), user)}, nil)
}

// GrantInitialAccess installs the direct system and environment grants in one OpenFGA write.
func (a *RelationshipAdapter) GrantInitialAccess(ctx context.Context, environmentID uuid.UUID, principals []Principal) error {
	environment, err := Environment(environmentID).tupleValue()
	if err != nil {
		return err
	}
	writes := make([]*openfgav1.TupleKey, 0, 2*len(principals))
	for _, principal := range principals {
		user, err := principal.tupleValue()
		if err != nil {
			return err
		}
		writes = append(writes, tuple.NewTupleKey(systemObject, string(RelationAdmin), user), tuple.NewTupleKey(environment, string(RelationOwner), user))
	}
	return a.changeTuples(ctx, writes, nil)
}

func (a *RelationshipAdapter) DeleteGlobalAdministrator(ctx context.Context, principal Principal) error {
	user, err := a.checkGlobalAdminRemoval(ctx, principal, true)
	if err != nil {
		return err
	}
	return a.changeTuples(ctx, nil, []*openfgav1.TupleKeyWithoutCondition{{Object: systemObject, Relation: string(RelationAdmin), User: user}})
}

// checkGlobalAdminRemoval uses the direct grants to find a usable survivor.
// Removing an identity also excludes its memberships in administrator groups.
func (a *RelationshipAdapter) checkGlobalAdminRemoval(ctx context.Context, principal Principal, revokingGrant bool) (string, error) {
	user, err := principal.tupleValue()
	if err != nil && !revokingGrant {
		return "", err
	}
	admins, err := a.ListGlobalAdministrators(ctx)
	if err != nil {
		return "", err
	}
	if !revokingGrant {
		principal = principal.Identity()
	}
	if !revokingGrant && principal.Kind == PrincipalUser || slices.Contains(admins, principal) {
		_, err = a.hasEligiblePrincipal(ctx, admins, principal, !revokingGrant, ErrLastGlobalAdmin)
	} else if revokingGrant {
		return "", ErrInvalidPrincipal
	}
	return user, err
}
