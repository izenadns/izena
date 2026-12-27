package authz

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/tuple"

	"github.com/izenadns/izena/internal/db"
)

func validCredentialGrant(grant db.CredentialGrant) bool {
	return grant.EnvironmentID != uuid.Nil && (grant.Parent == nil || grant.Parent.Valid()) &&
		(grant.ItemID == nil || grant.Parent != nil && ValidItemID(*grant.ItemID) && Relation(grant.Role) != RelationOwner) &&
		IsEnvironmentRole(Relation(grant.Role))
}

var ErrInvalidCredentialGrant = errors.New("invalid credential grant")

const maxCredentialGrants = 100

func credentialPrincipal(token db.APITokenRecord) Principal {
	kind, owner := PrincipalUser, token.UserID
	if owner == uuid.Nil {
		kind, owner = PrincipalServiceAccount, token.ServiceAccountID
	}
	return Principal{Kind: kind, ID: owner, CredentialID: token.ID}
}

type credentialScopeKey struct{}

// CredentialCeilings groups the active token's grants for per-parent revisions.
// The zero parent contains grants inherited from the environment.
func CredentialCeilings(ctx context.Context, actor Principal, env uuid.UUID) map[db.ParentRef][]string {
	scope, ok := ctx.Value(credentialScopeKey{}).(admittedCredential)
	if !ok || scope.principal != actor || !actor.UsesPersonalCredential() {
		return nil
	}
	result := make(map[db.ParentRef][]string)
	for path, grants := range scope.paths {
		if path.EnvironmentID == env {
			for _, grant := range grants {
				result[path.Parent] = append(result[path.Parent], grant.GetRelation()+"\x00"+path.ItemID)
			}
		}
	}
	for _, roles := range result {
		slices.Sort(roles)
	}
	return result
}

// FreshRead forces the next authorization check to reload the bearer credential
// before returning the result of a potentially long-running read.
func FreshRead(ctx context.Context) context.Context {
	return context.WithValue(ctx, credentialScopeKey{}, admittedCredential{})
}

type admittedCredential struct {
	principal Principal
	object    string
	paths     map[Resource][]*openfgav1.TupleKey
	read      bool
}

// ResolveBearerCredential resolves a Dex-verified ID to its active owner.
// Only HTTP reads carry the scope forward. Mutations reload it under their lock.
func (a *RequestAuthorizer) ResolveBearerCredential(ctx context.Context, id uuid.UUID, read bool) (context.Context, Principal, error) {
	return a.resolveCredential(ctx, id, read, nil)
}

func (a *RequestAuthorizer) resolveCredential(ctx context.Context, id uuid.UUID, read bool, expected *Principal) (context.Context, Principal, error) {
	withGrants := read || expected != nil
	token, err := a.loadCredential(ctx, id, withGrants)
	if errors.Is(err, db.ErrAPITokenNotFound) {
		return nil, Principal{}, ErrForbidden
	}
	if err := cmp.Or(ctx.Err(), err); err != nil {
		return nil, Principal{}, dependencyError(err)
	}
	principal := credentialPrincipal(token)
	if id == uuid.Nil || token.ID != id || (token.ServiceAccountID == uuid.Nil) == (token.UserID == uuid.Nil) ||
		expected != nil && *expected != principal {
		return nil, Principal{}, ErrForbidden
	}
	if withGrants {
		ctx, err = contextWithCredential(ctx, principal, token.Grants, read)
	}
	return ctx, principal, err
}

func contextWithCredential(ctx context.Context, principal Principal, grants []db.CredentialGrant, read bool) (context.Context, error) {
	scope := admittedCredential{principal: principal, read: read}
	if principal.UsesPersonalCredential() {
		if grants == nil || len(grants) > maxCredentialGrants {
			return nil, ErrAuthorizationStore
		}
		scope.object = tuple.BuildObject("personal_credential", principal.CredentialID.String())
		user := tuple.BuildObject(string(PrincipalUser), principal.ID.String())
		scope.paths = make(map[Resource][]*openfgav1.TupleKey, len(grants))
		for _, grant := range grants {
			if !validCredentialGrant(grant) {
				return nil, ErrAuthorizationStore
			}
			path := scopedResource(grant)
			scope.paths[path] = append(scope.paths[path], tuple.NewTupleKey(scope.object, grant.Role, user))
		}
	}
	return context.WithValue(ctx, credentialScopeKey{}, scope), nil
}

func authorizationSubject(ctx context.Context, principal Principal) (string, admittedCredential, error) {
	if !principal.validRequestSubject() {
		return "", admittedCredential{}, ErrInvalidPrincipal
	}
	user, err := principal.Identity().tupleValue()
	if err != nil || principal.CredentialID == uuid.Nil {
		return user, admittedCredential{}, err
	}
	scope, ok := ctx.Value(credentialScopeKey{}).(admittedCredential)
	if !ok || scope.principal != principal {
		return "", admittedCredential{}, ErrAuthorizationStore
	}
	return user, scope, nil
}

// CredentialGrantParents validates a proposed ceiling and returns the parent
// identifiers the application needs to resolve before checking permissions.
func CredentialGrantParents(grants []db.CredentialGrant) ([]db.ParentRef, error) {
	if len(grants) > maxCredentialGrants {
		return nil, ErrInvalidCredentialGrant
	}
	type grantKey struct {
		path Resource
		role string
	}
	seen := make(map[grantKey]bool, len(grants))
	var parents []db.ParentRef
	for _, grant := range grants {
		key := grantKey{scopedResource(grant), grant.Role}
		if !validCredentialGrant(grant) || seen[key] {
			return nil, ErrInvalidCredentialGrant
		}
		seen[key] = true
		if grant.Parent != nil {
			parents = append(parents, *grant.Parent)
		}
	}
	return parents, nil
}

// ValidateCredentialGrants checks a validated ceiling against the owner's live
// permissions using parent bindings resolved by the caller.
func (a *RelationshipAdapter) ValidateCredentialGrants(ctx context.Context, ownerID uuid.UUID, grants []db.CredentialGrant, parents map[db.ParentRef]uuid.UUID) error {
	user := tuple.BuildObject(string(PrincipalUser), ownerID.String())
	checks := make([]*openfgav1.BatchCheckItem, 0, len(grants))
	var err error
	for _, grant := range grants {
		if grant.Parent != nil && parents[*grant.Parent] != grant.EnvironmentID {
			return ErrInvalidCredentialGrant
		}
		checks, err = appendResourceChecks(checks, user, scopedResource(grant), admittedCredential{}, Relation(grant.Role))
		if err != nil {
			return err
		}
	}
	allowed := 0
	if err := a.batchCheck(ctx, checks, func(int) { allowed++ }); err != nil || allowed == len(checks) {
		return err
	}
	return ErrForbidden
}

func scopedResource(grant db.CredentialGrant) Resource {
	if grant.Parent == nil {
		return Environment(grant.EnvironmentID)
	}
	if grant.ItemID != nil {
		return Item(grant.EnvironmentID, ResourceTarget{Parent: *grant.Parent, ItemID: *grant.ItemID})
	}
	return Parent(grant.EnvironmentID, *grant.Parent)
}
