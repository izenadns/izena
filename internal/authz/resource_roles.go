package authz

import (
	"cmp"
	"context"
)

// ResourceRoles returns the effective role for each resource OpenFGA allows.
func (a *RelationshipAdapter) ResourceRoles(ctx context.Context, principal Principal, resources []Resource, relations ...Relation) (map[Resource]Relation, error) {
	if err := ctx.Err(); err != nil {
		return nil, dependencyError(err)
	}
	user, scope, err := authorizationSubject(ctx, principal)
	if err != nil {
		return nil, err
	}
	return a.resourceRoles(ctx, user, scope, resources, relations...)
}

// ResourceRole returns the first allowed role in the requested order, or the
// strongest environment role when no order is specified.
func (a *RelationshipAdapter) ResourceRole(ctx context.Context, principal Principal, resource Resource, relations ...Relation) (Relation, error) {
	// Zone reads resolve the strongest role several times per request.
	// Owner implies admin and operator implies viewer, so only one of
	// the outer roles can still affect the answer after this batch.
	resources := []Resource{resource}
	if resource.Kind != ResourceZone || len(relations) != 0 {
		roles, err := a.ResourceRoles(ctx, principal, resources, relations...)
		return roles[resource], err
	}
	roles, err := a.ResourceRoles(ctx, principal, resources, RelationAdmin, RelationOperator)
	role := roles[resource]
	if err != nil || role == RelationOperator {
		return role, err
	}
	remaining := RelationViewer
	if role == RelationAdmin {
		remaining = RelationOwner
	}
	roles, err = a.ResourceRoles(ctx, principal, resources, remaining)
	if err != nil {
		return "", err
	}
	return cmp.Or(roles[resource], role), nil
}
