package authz

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
	"google.golang.org/protobuf/types/known/structpb"
)

func zonePathContext(prefix string, environmentID uuid.UUID, target ZoneTarget) *structpb.Struct {
	return &structpb.Struct{Fields: map[string]*structpb.Value{
		prefix + "environment": structpb.NewStringValue(environmentID.String()),
		prefix + "server":      structpb.NewStringValue(target.ServerID.String()),
		prefix + "zone":        structpb.NewStringValue(target.ZoneID),
	}}
}

// ChangeEnvironmentGrant writes an environment role grant atomically. An
// empty role denotes an absent grant. For a present grant, an empty target
// list denotes environment-wide access.
func (a *RelationshipAdapter) ChangeEnvironmentGrant(ctx context.Context, principal Principal, oldRelation, newRelation Relation, environmentID uuid.UUID, oldTargets, newTargets []ZoneTarget) error {
	if oldRelation == "" && newRelation == "" {
		return ErrInvalidRelation
	}
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	previous, err := grantKeys(user, oldRelation, environmentID, oldTargets)
	if err != nil {
		return err
	}
	next, err := grantKeys(user, newRelation, environmentID, newTargets)
	if err != nil {
		return err
	}
	// OpenFGA rejects writing and deleting the same tuple in one request.
	if oldRelation == newRelation {
		for _, write := range next {
			if index := slices.IndexFunc(previous, func(key *openfgav1.TupleKeyWithoutCondition) bool {
				return key.GetObject() == write.GetObject()
			}); index >= 0 {
				previous = slices.Delete(previous, index, index+1)
			}
		}
	}
	writes := tuple.TupleKeysWithoutConditionToTupleKeys(next...)
	for index, target := range newTargets {
		writes[index].Condition = tuple.NewRelationshipCondition("server_zone_scope", zonePathContext("grant_", environmentID, target))
	}
	return a.changeTuples(ctx, writes, previous)
}

func grantKeys(user string, relation Relation, environmentID uuid.UUID, targets []ZoneTarget) ([]*openfgav1.TupleKeyWithoutCondition, error) {
	if relation == "" && len(targets) == 0 {
		return nil, nil
	}
	if !IsEnvironmentRole(relation) {
		return nil, ErrInvalidRelation
	}
	if environmentID == uuid.Nil || len(targets) > 100 {
		return nil, ErrInvalidResource
	}
	if len(targets) == 0 {
		return []*openfgav1.TupleKeyWithoutCondition{{Object: tuple.BuildObject(string(ResourceEnvironment), environmentID.String()), Relation: string(relation), User: user}}, nil
	}
	if relation == RelationOwner {
		return nil, ErrInvalidRelation
	}
	keys := make([]*openfgav1.TupleKeyWithoutCondition, 0, len(targets))
	for _, target := range targets {
		if !target.Valid() {
			return nil, ErrInvalidResource
		}
		keys = append(keys, &openfgav1.TupleKeyWithoutCondition{Object: zoneObject(environmentID, target), Relation: "zone_" + string(relation), User: user})
	}
	return keys, nil
}

// ListEnvironmentPaths returns catalog viewer access when environmentID is
// uuid.Nil. A nil catalog means unrestricted access. With an environment ID it
// returns scoped roles within that environment. Callers resolve registrations.
func (a *RelationshipAdapter) ListEnvironmentPaths(ctx context.Context, principal Principal, environmentID uuid.UUID, roles ...Relation) (map[Resource]Relation, error) {
	user, scope, err := authorizationSubject(ctx, principal)
	if err != nil {
		return nil, err
	}
	catalog := environmentID == uuid.Nil
	var environments []uuid.UUID
	if catalog && len(scope.paths) == 0 {
		if systemRoles, err := a.resourceRoles(ctx, user, admittedCredential{}, []Resource{System()}, RelationAdmin); err != nil || len(systemRoles) > 0 {
			return nil, err
		}
		environments, err = a.listObjects(ctx, user, string(ResourceEnvironment), RelationViewer)
		if err != nil {
			return nil, err
		}
	}
	candidates := make(map[Resource]struct{})
	readOwnerGrants := len(scope.paths) == 0
	for path := range scope.paths {
		if !catalog && path.EnvironmentID != environmentID {
			continue
		}
		// A broad ceiling may include exact zone grants held by the owner.
		if path.Kind != ResourceZone {
			readOwnerGrants = true
		}
		if catalog || path.Kind != ResourceEnvironment {
			candidates[path] = struct{}{}
		}
	}
	if readOwnerGrants {
		if err := a.collectOwnerZones(ctx, principal, environmentID, user, candidates); err != nil {
			return nil, err
		}
	}

	if catalog {
		roles = []Relation{RelationViewer}
	}
	visible, err := a.resourceRoles(ctx, user, scope, slices.Collect(maps.Keys(candidates)), roles...)
	if err != nil {
		return nil, err
	}
	for _, id := range environments {
		visible[Environment(id)] = RelationViewer
	}
	return visible, nil
}

func (a *RelationshipAdapter) collectOwnerZones(ctx context.Context, principal Principal, environmentID uuid.UUID, user string, candidates map[Resource]struct{}) error {
	subjects := []string{user}
	if principal.Kind == PrincipalUser {
		groups, err := a.listObjects(ctx, user, "group", RelationMember)
		if err != nil {
			return err
		}
		for _, groupID := range groups {
			subjects = append(subjects, tuple.FromUserParts(string(PrincipalGroup), groupID.String(), string(RelationMember)))
		}
	}
	for _, subject := range subjects {
		if err := a.walkGrants(ctx, storage.ReadFilter{Object: "zone:", User: subject}, environmentID, func(_ *openfgav1.TupleKey, grant Relationship) {
			candidates[grant.Resource] = struct{}{}
		}); err != nil {
			return err
		}
	}
	return nil
}

// walkGrants reads persisted grants without evaluating
// effective access, so lifecycle cleanup can still discover stale grants.
func (a *RelationshipAdapter) walkGrants(ctx context.Context, filter storage.ReadFilter, environmentID uuid.UUID, visit func(*openfgav1.TupleKey, Relationship)) error {
	zone := tuple.GetType(filter.Object) == string(ResourceZone)
	parent := environmentID.String()
	return a.walkTuples(ctx, filter, func(key *openfgav1.TupleKey) error {
		role, scoped := strings.CutPrefix(key.GetRelation(), "zone_")
		relation := Relation(role)
		if zone != scoped || !IsEnvironmentRole(relation) || zone && relation == RelationOwner {
			return ErrAuthorizationStore
		}
		resource := Environment(environmentID)
		if zone {
			condition := key.GetCondition()
			fields := condition.GetContext().GetFields()
			environment := fields["grant_environment"].GetStringValue()
			server, zoneID := fields["grant_server"].GetStringValue(), fields["grant_zone"].GetStringValue()
			if condition.GetName() != "server_zone_scope" || environment == "" || server == "" || zoneID == "" {
				return ErrAuthorizationStore
			}
			if environmentID != uuid.Nil && environment != parent {
				return nil
			}
			resource = Zone(parseTupleID(environment), ZoneTarget{ServerID: parseTupleID(server), ZoneID: zoneID})
			if expected, err := resource.tupleValue(); err != nil || key.GetObject() != expected {
				return ErrAuthorizationStore
			}
		}
		principal, err := parsePrincipalTuple(key.GetUser())
		if err != nil {
			return ErrAuthorizationStore
		}
		visit(key, Relationship{Principal: principal, Relation: relation, Resource: resource})
		return nil
	})
}
