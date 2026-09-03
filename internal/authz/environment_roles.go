package authz

import (
	"context"
	"strconv"
	"strings"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
)

// VisibleEnvironmentIDs discovers broad access through OpenFGA and adds the
// parents of effective server and zone grants. Nil means unrestricted discovery.
func (a *RelationshipAdapter) VisibleEnvironmentIDs(ctx context.Context, principal Principal) ([]string, error) {
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	grants, err := credentialGrants(ctx, principal)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]struct{})
	if len(grants) != 0 {
		candidates := make([]string, 0, len(grants))
		for _, grant := range grants {
			if grant.ServerID == "" {
				candidates = append(candidates, grant.EnvironmentID)
			}
		}
		roles, err := a.EnvironmentRoles(ctx, principal, candidates)
		if err != nil {
			return nil, err
		}
		for id := range roles {
			ids[id] = struct{}{}
		}
	} else {
		owner := principal
		owner.CredentialID = ""
		admin, err := a.IsGlobalAdmin(ctx, owner)
		if err != nil {
			return nil, err
		}
		if admin {
			return nil, nil
		}
		response, err := a.server.ListObjects(ctx, &openfgav1.ListObjectsRequest{
			StoreId: a.storeID, AuthorizationModelId: a.modelID,
			Type: "environment", Relation: string(RelationViewer), User: user,
			Consistency: openfgav1.ConsistencyPreference_HIGHER_CONSISTENCY,
		})
		if err != nil {
			return nil, dependencyError(err)
		}
		if err := ctx.Err(); err != nil {
			return nil, dependencyError(err)
		}
		for _, object := range response.GetObjects() {
			id, ok := strings.CutPrefix(object, "environment:")
			if !ok || !validIdentifier(id) {
				return nil, ErrAuthorizationStore
			}
			ids[id] = struct{}{}
		}
	}
	scoped, err := a.ListPrincipalScopedGrants(ctx, principal, "")
	if err != nil {
		return nil, err
	}
	for _, grant := range scoped {
		ids[grant.EnvironmentID] = struct{}{}
	}
	result := make([]string, 0, len(ids))
	for id := range ids {
		result = append(result, id)
	}
	return result, nil
}

// EnvironmentRoles projects model decisions into the role labels shown by the
// API. No membership traversal or permission inheritance is evaluated in Go.
func (a *RelationshipAdapter) EnvironmentRoles(ctx context.Context, principal Principal, ids []string) (map[string]Relation, error) {
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	roles := make(map[string]Relation, len(ids))
	grants, err := credentialGrants(ctx, principal)
	if err != nil {
		return nil, err
	}
	checks := make([]*openfgav1.BatchCheckItem, 0, len(ids)*len(membershipRelations))
	for _, id := range ids {
		resource := Environment(id)
		object, err := resource.tupleValue()
		if err != nil {
			return nil, err
		}
		for _, relation := range membershipRelations {
			if !credentialAllows(grants, relation, id, "", "") {
				continue
			}
			checks = append(checks, &openfgav1.BatchCheckItem{
				TupleKey:         &openfgav1.CheckRequestTupleKey{User: user, Relation: string(relation), Object: object},
				ContextualTuples: systemContext(resource, object),
				CorrelationId:    strconv.Itoa(len(checks)),
			})
		}
	}
	allowed, err := a.allowedBatchChecks(ctx, checks)
	if err != nil {
		return nil, err
	}
	for _, tuple := range allowed {
		id := strings.TrimPrefix(tuple.GetObject(), "environment:")
		if roles[id] == "" {
			roles[id] = Relation(tuple.GetRelation())
		}
	}
	return roles, nil
}
