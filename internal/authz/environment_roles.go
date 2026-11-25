package authz

import "context"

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
	roles, err := a.ResourceRoles(ctx, principal, []Resource{resource}, relations...)
	return roles[resource], err
}
