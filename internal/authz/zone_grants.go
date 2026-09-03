package authz

import (
	"context"
	"sort"
	"strings"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"google.golang.org/protobuf/types/known/structpb"
)

func zoneRelation(role Relation) (Relation, bool) {
	if role == RelationOwner || EnvironmentRoleRank(role) == 0 {
		return "", false
	}
	return "zone_" + role, true
}

func zoneContext(environmentID string, target ZoneTarget) (*structpb.Struct, error) {
	if !validIdentifier(environmentID) || !target.Valid() {
		return nil, ErrInvalidResource
	}
	return structpb.NewStruct(map[string]any{
		"grant_environment": environmentID,
		"grant_server":      target.ServerID,
		"grant_zone":        target.ZoneID,
	})
}

func zoneRequestContext(environmentID string, target ZoneTarget) (*structpb.Struct, error) {
	if !validIdentifier(environmentID) || !target.Valid() {
		return nil, ErrInvalidResource
	}
	return structpb.NewStruct(map[string]any{
		"requested_environment": environmentID,
		"requested_server":      target.ServerID,
		"requested_zone":        target.ZoneID,
	})
}

// DeleteZoneGrants removes the grants for one upstream zone across its
// registrations before PowerDNS deletes it.
func (a *RelationshipAdapter) DeleteZoneGrants(ctx context.Context, zoneID string, registrations ...ServerRegistration) error {
	var keys []*openfgav1.TupleKey
	for _, registration := range registrations {
		environmentID := registration.EnvironmentID
		target := ZoneTarget{ServerID: registration.ServerID, ZoneID: zoneID}
		if !validIdentifier(environmentID) || !target.Valid() {
			return ErrInvalidResource
		}
		object, err := Zone(environmentID, target).tupleValue()
		if err != nil {
			return err
		}
		err = a.walkTuples(ctx, storage.ReadFilter{Object: object}, func(tuple *openfgav1.Tuple) error {
			grant, err := a.zoneRelationshipFromTuple(tuple, environmentID)
			if err != nil {
				return err
			}
			if grant.EnvironmentID != environmentID || grant.ServerID != target.ServerID || grant.ZoneID != target.ZoneID {
				return ErrAuthorizationStore
			}
			keys = append(keys, tuple.GetKey())
			return nil
		})
		if err != nil {
			return err
		}
	}
	return a.deleteRelationshipTuples(ctx, deleteKeys(keys))
}

// DeleteServerZoneGrants removes selected-zone grants after detachment.
func (a *RelationshipAdapter) DeleteServerZoneGrants(ctx context.Context, environmentID, serverID string) (bool, error) {
	if !validIdentifier(environmentID) || !validIdentifier(serverID) {
		return false, ErrInvalidResource
	}
	var keys []*openfgav1.TupleKey
	err := a.walkDirectZoneRelationships(ctx, environmentID, "", func(key *openfgav1.TupleKey, grant Relationship) error {
		if grant.ServerID == serverID {
			keys = append(keys, key)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return len(keys) > 0, a.deleteRelationshipTuples(ctx, deleteKeys(keys))
}

// ReplaceGrant atomically replaces one environment role grant, including scope
// changes. Empty target lists denote environment-wide access; nonempty lists
// identify exact selected zones. Unchanged tuples are retained in place.
func (a *RelationshipAdapter) ReplaceGrant(ctx context.Context, principal Principal, oldRelation, newRelation Relation, environmentID string, oldTargets, newTargets []ZoneTarget) error {
	if EnvironmentRoleRank(oldRelation) == 0 || EnvironmentRoleRank(newRelation) == 0 {
		return ErrInvalidPrincipal
	}
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	previous, err := grantTuples(user, oldRelation, environmentID, oldTargets)
	if err != nil {
		return err
	}
	next, err := grantTuples(user, newRelation, environmentID, newTargets)
	if err != nil {
		return err
	}
	oldSet := make(map[string]struct{}, len(previous))
	for _, tuple := range previous {
		oldSet[tuple.GetRelation()+"\x00"+tuple.GetObject()] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(next))
	writes := make([]*openfgav1.TupleKey, 0, len(next))
	for _, tuple := range next {
		key := tuple.GetRelation() + "\x00" + tuple.GetObject()
		newSet[key] = struct{}{}
		if _, unchanged := oldSet[key]; !unchanged {
			writes = append(writes, tuple)
		}
	}
	deletes := make([]*openfgav1.TupleKeyWithoutCondition, 0, len(previous))
	for _, tuple := range previous {
		if _, retained := newSet[tuple.GetRelation()+"\x00"+tuple.GetObject()]; !retained {
			deletes = append(deletes, &openfgav1.TupleKeyWithoutCondition{User: user, Relation: tuple.GetRelation(), Object: tuple.GetObject()})
		}
	}
	if len(writes) == 0 && len(deletes) == 0 {
		return nil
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

func grantTuples(user string, relation Relation, environmentID string, targets []ZoneTarget) ([]*openfgav1.TupleKey, error) {
	if EnvironmentRoleRank(relation) == 0 {
		return nil, ErrInvalidRelation
	}
	if !validIdentifier(environmentID) || len(targets) > 100 {
		return nil, ErrInvalidResource
	}
	if len(targets) == 0 {
		object, err := Environment(environmentID).tupleValue()
		if err != nil {
			return nil, err
		}
		return []*openfgav1.TupleKey{{User: user, Relation: string(relation), Object: object}}, nil
	}
	direct, ok := zoneRelation(relation)
	if !ok {
		return nil, ErrInvalidRelation
	}
	tuples := make([]*openfgav1.TupleKey, 0, len(targets))
	seen := make(map[ZoneTarget]struct{}, len(targets))
	for _, target := range targets {
		if _, duplicate := seen[target]; duplicate {
			return nil, ErrInvalidResource
		}
		seen[target] = struct{}{}
		condition, err := zoneContext(environmentID, target)
		if err != nil {
			return nil, err
		}
		object, err := Zone(environmentID, target).tupleValue()
		if err != nil {
			return nil, err
		}
		tuples = append(tuples, &openfgav1.TupleKey{User: user, Relation: string(direct), Object: object, Condition: &openfgav1.RelationshipCondition{Name: "server_zone_scope", Context: condition}})
	}
	return tuples, nil
}

// CheckZone evaluates an environment/zone permission with the parent tuple
// supplied contextually. No DNS catalog or zone shadow table is needed.
func (a *RelationshipAdapter) CheckZone(ctx context.Context, principal Principal, relation Relation, environmentID string, target ZoneTarget) (bool, error) {
	if EnvironmentRoleRank(relation) == 0 {
		return false, ErrInvalidRelation
	}
	check, err := zoneCheckItem(principal, environmentID, target)
	if err != nil {
		return false, err
	}
	grants, err := credentialGrants(ctx, principal)
	if err != nil {
		return false, err
	}
	if !credentialAllows(grants, relation, environmentID, target.ServerID, target.ZoneID) {
		return false, nil
	}
	response, err := a.server.Check(ctx, &openfgav1.CheckRequest{
		StoreId: a.storeID, AuthorizationModelId: a.modelID,
		TupleKey:         &openfgav1.CheckRequestTupleKey{User: check.TupleKey.User, Relation: string(relation), Object: check.TupleKey.Object},
		ContextualTuples: check.ContextualTuples,
		Context:          check.Context,
	})
	if err != nil {
		return false, dependencyError(err)
	}
	if response == nil {
		return false, ErrAuthorizationStore
	}
	return response.GetAllowed(), nil
}

func zoneCheckItem(principal Principal, environmentID string, target ZoneTarget) (*openfgav1.BatchCheckItem, error) {
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	conditionContext, err := zoneRequestContext(environmentID, target)
	if err != nil {
		return nil, err
	}
	object, err := Zone(environmentID, target).tupleValue()
	if err != nil {
		return nil, err
	}
	return &openfgav1.BatchCheckItem{
		TupleKey: &openfgav1.CheckRequestTupleKey{User: user, Object: object},
		ContextualTuples: &openfgav1.ContextualTupleKeys{TupleKeys: []*openfgav1.TupleKey{
			{User: "environment:" + environmentID, Relation: "environment", Object: object},
			{User: "system:global", Relation: "system", Object: "environment:" + environmentID},
		}},
		Context: conditionContext,
	}, nil
}

// EffectiveZoneRole resolves the strongest relationship and credential ceiling
// for the supplied environment and zone.
func (a *RelationshipAdapter) EffectiveZoneRole(ctx context.Context, principal Principal, environmentID string, target ZoneTarget) (Relation, error) {
	return a.strongestZoneRole(ctx, principal, environmentID, target, membershipRelations)
}

func (a *RelationshipAdapter) strongestZoneRole(ctx context.Context, principal Principal, environmentID string, target ZoneTarget, roles []Relation) (Relation, error) {
	check, err := zoneCheckItem(principal, environmentID, target)
	if err != nil {
		return "", err
	}
	grants, err := credentialGrants(ctx, principal)
	if err != nil {
		return "", err
	}
	checks := make([]*openfgav1.BatchCheckItem, 0, len(roles))
	for _, role := range roles {
		if !credentialAllows(grants, role, environmentID, target.ServerID, target.ZoneID) {
			continue
		}
		checks = append(checks, &openfgav1.BatchCheckItem{
			TupleKey:         &openfgav1.CheckRequestTupleKey{User: check.TupleKey.User, Relation: string(role), Object: check.TupleKey.Object},
			ContextualTuples: check.ContextualTuples,
			Context:          check.Context,
			CorrelationId:    string(role),
		})
	}
	allowed, err := a.allowedBatchChecks(ctx, checks)
	if err != nil || len(allowed) == 0 {
		return "", err
	}
	return Relation(allowed[0].GetRelation()), nil
}

// ScopedRole is an effective role at a server or exact zone path.
type ScopedRole struct {
	EnvironmentID string
	ServerID      string
	ZoneID        string
	Relation      Relation
}

// ListPrincipalScopedGrants discovers effective server and zone roles without
// granting access to their parents. An empty environment ID discovers all scopes.
func (a *RelationshipAdapter) ListPrincipalScopedGrants(ctx context.Context, principal Principal, environmentID string) ([]ScopedRole, error) {
	user, err := principal.tupleValue()
	if err != nil {
		return nil, err
	}
	if environmentID != "" && !validIdentifier(environmentID) {
		return nil, ErrInvalidResource
	}
	grants, err := credentialGrants(ctx, principal)
	if err != nil {
		return nil, err
	}
	candidates := make(map[ScopedRole]struct{})
	readOwnerGrants := len(grants) == 0
	for _, grant := range grants {
		if environmentID != "" && grant.EnvironmentID != environmentID {
			continue
		}
		// A broad ceiling may include exact zone grants held by the owner.
		if grant.ZoneID == "" {
			readOwnerGrants = true
		}
		if grant.ServerID != "" {
			candidates[ScopedRole{EnvironmentID: grant.EnvironmentID, ServerID: grant.ServerID, ZoneID: grant.ZoneID}] = struct{}{}
		}
	}
	if readOwnerGrants {
		err := a.collectOwnerZones(ctx, principal, environmentID, user, grants, candidates)
		if err != nil {
			return nil, err
		}
	}

	effective := make([]ScopedRole, 0, len(candidates))
	serverEnvironments := make(map[string]string)
	inheritedRoles := make(map[string]Relation)
	for candidate := range candidates {
		boundEnvironment, known := serverEnvironments[candidate.ServerID]
		if !known {
			boundEnvironment, err = a.serverEnvironment(ctx, candidate.ServerID)
			if err != nil {
				return nil, err
			}
			serverEnvironments[candidate.ServerID] = boundEnvironment
		}
		if boundEnvironment != candidate.EnvironmentID {
			continue
		}
		if candidate.ZoneID == "" {
			inheritedRole, known := inheritedRoles[boundEnvironment]
			if !known {
				roles, roleErr := a.EnvironmentRoles(ctx, principal.Identity(), []string{boundEnvironment})
				if roleErr != nil {
					return nil, roleErr
				}
				inheritedRole = roles[boundEnvironment]
				inheritedRoles[boundEnvironment] = inheritedRole
			}
			// Server access inherits the owner's environment role and is
			// narrowed by the credential ceiling for this server.
			inheritedRank := EnvironmentRoleRank(inheritedRole)
			for _, role := range membershipRelations {
				if EnvironmentRoleRank(role) <= inheritedRank &&
					credentialAllows(grants, role, boundEnvironment, candidate.ServerID, "") {
					candidate.Relation = role
					break
				}
			}
		} else {
			target := ZoneTarget{ServerID: candidate.ServerID, ZoneID: candidate.ZoneID}
			// Discovery projects owner through the broad environment and server scopes.
			candidate.Relation, err = a.strongestZoneRole(ctx, principal, boundEnvironment, target, membershipRelations[1:])
			if err != nil {
				return nil, err
			}
		}
		if candidate.Relation != "" {
			effective = append(effective, candidate)
		}
	}
	sort.Slice(effective, func(i, j int) bool {
		left, right := effective[i], effective[j]
		if left.EnvironmentID != right.EnvironmentID {
			return left.EnvironmentID < right.EnvironmentID
		}
		if left.ServerID != right.ServerID {
			return left.ServerID < right.ServerID
		}
		return left.ZoneID < right.ZoneID
	})
	return effective, nil
}

func (a *RelationshipAdapter) collectOwnerZones(ctx context.Context, principal Principal, environmentID, user string, grants []CredentialGrant, candidates map[ScopedRole]struct{}) error {
	subjects := []string{user}
	if principal.Kind == PrincipalUser {
		groups, err := a.listGroupIDsForUser(ctx, principal.ID)
		if err != nil {
			return err
		}
		for _, groupID := range groups {
			subject, err := Group(groupID).tupleValue()
			if err != nil {
				return err
			}
			subjects = append(subjects, subject)
		}
	}
	for _, subject := range subjects {
		relationships, err := a.readDirectZoneRelationships(ctx, environmentID, subject)
		if err != nil {
			return err
		}
		for _, grant := range relationships {
			if credentialAllows(grants, RelationViewer, grant.EnvironmentID, grant.ServerID, grant.ZoneID) {
				candidates[ScopedRole{EnvironmentID: grant.EnvironmentID, ServerID: grant.ServerID, ZoneID: grant.ZoneID}] = struct{}{}
			}
		}
	}
	return nil
}

func (a *RelationshipAdapter) readDirectZoneRelationships(ctx context.Context, environmentID, user string) ([]Relationship, error) {
	result := make([]Relationship, 0)
	err := a.walkDirectZoneRelationships(ctx, environmentID, user, func(_ *openfgav1.TupleKey, grant Relationship) error {
		result = append(result, grant)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// walkDirectZoneRelationships reads persisted grants without evaluating
// effective access, so lifecycle cleanup can still discover stale grants.
func (a *RelationshipAdapter) walkDirectZoneRelationships(ctx context.Context, environmentID, user string, visit func(*openfgav1.TupleKey, Relationship) error) error {
	return a.walkTuples(ctx, storage.ReadFilter{Object: "zone:", User: user}, func(tuple *openfgav1.Tuple) error {
		key := tuple.GetKey()
		if key == nil || user != "" && key.GetUser() != user {
			return ErrAuthorizationStore
		}
		relationship, err := a.zoneRelationshipFromTuple(tuple, environmentID)
		if err != nil {
			return err
		}
		if relationship.ZoneID != "" {
			return visit(key, relationship)
		}
		return nil
	})
}

func (a *RelationshipAdapter) zoneRelationshipFromTuple(tuple *openfgav1.Tuple, environmentID string) (Relationship, error) {
	key := tuple.GetKey()
	relation := Relation(strings.TrimPrefix(key.GetRelation(), "zone_"))
	direct, ok := zoneRelation(relation)
	if key == nil || !ok || key.GetRelation() != string(direct) || !strings.HasPrefix(key.GetObject(), "zone:") {
		return Relationship{}, ErrAuthorizationStore
	}
	condition := key.GetCondition()
	if condition == nil || condition.GetName() != "server_zone_scope" || condition.GetContext() == nil {
		return Relationship{}, ErrAuthorizationStore
	}
	fields := condition.GetContext().GetFields()
	envValue, envOK := fields["grant_environment"]
	serverValue, serverOK := fields["grant_server"]
	zoneValue, zoneOK := fields["grant_zone"]
	if !envOK || !serverOK || !zoneOK || envValue == nil || serverValue == nil || zoneValue == nil {
		return Relationship{}, ErrAuthorizationStore
	}
	envString, envStringOK := envValue.GetKind().(*structpb.Value_StringValue)
	serverString, serverStringOK := serverValue.GetKind().(*structpb.Value_StringValue)
	zoneString, zoneStringOK := zoneValue.GetKind().(*structpb.Value_StringValue)
	if !envStringOK || !serverStringOK || !zoneStringOK {
		return Relationship{}, ErrAuthorizationStore
	}
	if environmentID != "" && envString.StringValue != environmentID {
		return Relationship{}, nil
	}
	target := ZoneTarget{ServerID: serverString.StringValue, ZoneID: zoneString.StringValue}
	if !validIdentifier(envString.StringValue) || !target.Valid() {
		return Relationship{}, ErrAuthorizationStore
	}
	expectedObject, objectErr := Zone(envString.StringValue, target).tupleValue()
	if objectErr != nil || key.GetObject() != expectedObject {
		return Relationship{}, ErrAuthorizationStore
	}
	principal, err := parsePrincipalTuple(key.GetUser())
	if err != nil {
		return Relationship{}, ErrAuthorizationStore
	}
	return Relationship{Principal: principal, Relation: relation, Resource: Zone(envString.StringValue, target), EnvironmentID: envString.StringValue, ServerID: target.ServerID, ZoneID: target.ZoneID}, nil
}
