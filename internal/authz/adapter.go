package authz

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/google/uuid"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	openfgaserver "github.com/openfga/openfga/pkg/server"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/tuple"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// RelationshipPrincipalActivity determines whether a direct administrator can
// still sign in through an enabled provider or use an active machine credential.
type RelationshipPrincipalActivity interface {
	PrincipalEligibleForRetention(context.Context, Principal) (bool, error)
}

// RelationshipAdapter binds each operation to this replica's installed model.
type RelationshipAdapter struct {
	modelState
	server    *openfgaserver.Server
	datastore storage.OpenFGADatastore
	activity  RelationshipPrincipalActivity
	probe     chan struct{}
}

// appendResourceChecks shares the same resource facts across its role checks.
func appendResourceChecks(checks []*openfgav1.BatchCheckItem, user string, resource Resource, scope admittedCredential, relations ...Relation) ([]*openfgav1.BatchCheckItem, error) {
	object, err := resource.tupleValue()
	if err != nil {
		return nil, err
	}
	var contextual *openfgav1.ContextualTupleKeys
	var itemPath *structpb.Struct
	var prefix string
	if resource.Kind == ResourceSystem {
		// A personal credential can never inherit the owner's directory privileges.
		user = cmp.Or(scope.object, user)
	} else {
		environmentID, target := resource.EnvironmentID, resource.ResourceTarget
		systemLink := tuple.NewTupleKey(object, "system", systemObject)
		tuples := []*openfgav1.TupleKey{systemLink}
		if resource.Kind == ResourceItem {
			systemLink.Object = tuple.BuildObject(string(ResourceEnvironment), environmentID.String())
			tuples = append(tuples, tuple.NewTupleKey(object, "environment", systemLink.Object))
			itemPath = itemPathContext("requested_", environmentID, target)
		}
		if len(scope.paths) > 0 {
			prefix = "credential_"
			tuples = append(tuples, tuple.NewTupleKey(object, "credential_scope", scope.object))
			for _, path := range []Resource{Environment(environmentID), Parent(environmentID, target.Parent), Item(environmentID, target)} {
				tuples = append(tuples, scope.paths[path]...)
			}
		}
		contextual = &openfgav1.ContextualTupleKeys{TupleKeys: tuples}
	}
	for _, relation := range relations {
		if resource.Kind == ResourceSystem && relation != RelationAdmin ||
			resource.Kind != ResourceSystem && !IsEnvironmentRole(relation) {
			return nil, ErrInvalidRelation
		}
		checks = append(checks, &openfgav1.BatchCheckItem{
			TupleKey:         tuple.NewCheckRequestTupleKey(object, prefix+string(relation), user),
			ContextualTuples: contextual, Context: itemPath,
		})
	}
	return checks, nil
}

// OpenFGA cancels redundant branches when it finds a matching grant.
// Keep the original caller so the PostgreSQL adapter can distinguish
// that cancellation from a request that has actually ended.
type decisionCallerKey struct{}

func decisionContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, decisionCallerKey{}, ctx)
}

func (a *RelationshipAdapter) listObjects(ctx context.Context, user, kind string, relation Relation) ([]uuid.UUID, error) {
	response, err := a.server.ListObjects(decisionContext(ctx), &openfgav1.ListObjectsRequest{
		StoreId: a.storeID, AuthorizationModelId: a.modelID,
		Type: kind, Relation: string(relation), User: user,
		Consistency: openfgav1.ConsistencyPreference_HIGHER_CONSISTENCY,
	})
	if err := cmp.Or(ctx.Err(), err); err != nil {
		return nil, dependencyError(err)
	}
	ids := make([]uuid.UUID, 0, len(response.GetObjects()))
	for _, object := range response.GetObjects() {
		objectType, value := tuple.SplitObject(object)
		id := parseTupleID(value)
		if objectType != kind || id == uuid.Nil {
			return nil, ErrAuthorizationStore
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// resourceRoles returns the first requested relation OpenFGA allows on each resource.
func (a *RelationshipAdapter) resourceRoles(ctx context.Context, user string, scope admittedCredential, resources []Resource, relations ...Relation) (map[Resource]Relation, error) {
	if len(relations) == 0 {
		relations = membershipRelations
	}
	checks := make([]*openfgav1.BatchCheckItem, 0, len(resources)*len(relations))
	var err error
	for _, resource := range resources {
		checks, err = appendResourceChecks(checks, user, resource, scope, relations...)
		if err != nil {
			return nil, err
		}
	}
	roles := make(map[Resource]Relation, len(resources))
	if err := a.batchCheck(ctx, checks, func(index int) {
		// Each resource's checks are sent in role precedence order.
		if resource := resources[index/len(relations)]; roles[resource] == "" {
			roles[resource] = relations[index%len(relations)]
		}
	}); err != nil {
		return nil, err
	}
	return roles, nil
}

// batchCheck visits allowed checks in request order and rejects any missing or failed decision.
func (a *RelationshipAdapter) batchCheck(ctx context.Context, checks []*openfgav1.BatchCheckItem, allow func(int)) error {
	if len(checks) == 0 {
		return nil
	}
	for index, check := range checks {
		check.CorrelationId = strconv.Itoa(index)
	}
	response, err := a.server.BatchCheck(decisionContext(ctx), &openfgav1.BatchCheckRequest{
		StoreId: a.storeID, AuthorizationModelId: a.modelID, Checks: checks,
		Consistency: openfgav1.ConsistencyPreference_HIGHER_CONSISTENCY,
	})
	if err := cmp.Or(ctx.Err(), err); err != nil {
		return dependencyError(err)
	}
	for index, check := range checks {
		decision, ok := response.GetResult()[check.GetCorrelationId()].GetCheckResult().(*openfgav1.BatchCheckSingleResult_Allowed)
		if !ok {
			return ErrAuthorizationStore
		}
		if decision.Allowed {
			allow(index)
		}
	}
	return nil
}

func (a *RelationshipAdapter) changeTuples(ctx context.Context, writes storage.Writes, deletes storage.Deletes) error {
	if len(writes)+len(deletes) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return dependencyError(err)
	}
	request := &openfgav1.WriteRequest{StoreId: a.storeID, AuthorizationModelId: a.modelID}
	if len(deletes) > 0 {
		request.Deletes = &openfgav1.WriteRequestDeletes{TupleKeys: deletes, OnMissing: "ignore"}
	}
	if len(writes) > 0 {
		request.Writes = &openfgav1.WriteRequestWrites{TupleKeys: writes, OnDuplicate: "ignore"}
	}
	var outcome commitOutcome
	_, err := a.server.Write(context.WithValue(ctx, tupleWriteKey{}, &outcome), request)
	if err == nil || outcome == commitSucceeded {
		return nil
	}
	if uint32(status.Code(err)) == uint32(openfgav1.ErrorCode_cannot_allow_duplicate_tuples_in_one_request) {
		return ErrInvalidResource
	}
	cause := dependencyError(cmp.Or(ctx.Err(), err))
	if outcome == commitUnconfirmed {
		return errors.Join(ErrWriteUnconfirmed, cause)
	}
	return cause
}

func (a *RelationshipAdapter) listDirectPrincipals(ctx context.Context, relation Relation, object string, kind PrincipalKind) ([]Principal, error) {
	result := make([]Principal, 0)
	err := a.walkTuples(ctx, storage.ReadFilter{Relation: string(relation), Object: object}, func(key *openfgav1.TupleKey) error {
		principal, err := parsePrincipalTuple(key.GetUser())
		if err != nil || kind != "" && principal.Kind != kind {
			return ErrAuthorizationStore
		}
		result = append(result, principal)
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(result, func(left, right Principal) int {
		return cmp.Or(cmp.Compare(left.Kind, right.Kind), bytes.Compare(left.ID[:], right.ID[:]))
	})
	return result, nil
}

// The datastore reader supports an object-type filter even without a subject.
func (a *RelationshipAdapter) walkTuples(ctx context.Context, filter storage.ReadFilter, visit func(*openfgav1.TupleKey) error) error {
	iterator, err := a.datastore.Read(ctx, a.storeID, filter, storage.ReadOptions{})
	if err != nil {
		return dependencyError(err)
	}
	defer iterator.Stop()
	for {
		tuple, err := iterator.Next(ctx)
		if errors.Is(err, storage.ErrIteratorDone) {
			return nil
		}
		if err != nil {
			return dependencyError(err)
		}
		if err := visit(tuple.GetKey()); err != nil {
			return err
		}
	}
}

func parsePrincipalTuple(value string) (Principal, error) {
	kind, rawID, _ := tuple.ToUserParts(value)
	id, _ := uuid.Parse(rawID)
	principal := Principal{Kind: PrincipalKind(kind), ID: id}
	if canonical, err := principal.tupleValue(); err != nil || canonical != value {
		return Principal{}, ErrInvalidPrincipal
	}
	return principal, nil
}

func dependencyError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return errors.Join(ErrAuthorizationStore, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return errors.Join(ErrAuthorizationStore, context.DeadlineExceeded)
	default:
		return ErrAuthorizationStore
	}
}
