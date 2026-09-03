package authz

import (
	"context"
	"errors"
	"slices"
	"strings"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	serverconfig "github.com/openfga/openfga/pkg/server/config"
	"github.com/openfga/openfga/pkg/storage"
)

// PrincipalActivity resolves whether the directory identity is enabled.
type PrincipalActivity interface {
	PrincipalEnabled(context.Context, Principal) (bool, error)
}

// RelationshipPrincipalActivity distinguishes directory status from the ability
// to retain administrative access. Humans need a configured sign-in provider
// and service accounts need an enabled credential. OpenFGA owns role membership.
type RelationshipPrincipalActivity interface {
	PrincipalActivity
	PrincipalEligibleForRetention(context.Context, Principal) (bool, error)
}

// RelationshipAdapter is the only application-facing OpenFGA relationship
// boundary. It centralizes tuple IDs and rejects unsupported DNS object types.
type RelationshipAdapter struct {
	serverEnvironment func(context.Context, string) (string, error)
	environmentExists func(context.Context, string) (bool, error)
	server            interface {
		ListObjects(context.Context, *openfgav1.ListObjectsRequest) (*openfgav1.ListObjectsResponse, error)
		Check(context.Context, *openfgav1.CheckRequest) (*openfgav1.CheckResponse, error)
		BatchCheck(context.Context, *openfgav1.BatchCheckRequest) (*openfgav1.BatchCheckResponse, error)
		Write(context.Context, *openfgav1.WriteRequest) (*openfgav1.WriteResponse, error)
	}
	storeID  string
	modelID  string
	tuples   tupleReader
	activity RelationshipPrincipalActivity
}

type tupleReader interface {
	Read(context.Context, string, storage.ReadFilter, storage.ReadOptions) (storage.TupleIterator, error)
}

func NewRelationshipAdapter(runtime *Storage, state ModelState, activity RelationshipPrincipalActivity, serverEnvironment func(context.Context, string) (string, error), environmentExists func(context.Context, string) (bool, error)) (*RelationshipAdapter, error) {
	if activity == nil || serverEnvironment == nil || environmentExists == nil || runtime == nil || runtime.server == nil || !validIdentifier(state.StoreID) || !validIdentifier(state.ModelID) {
		return nil, ErrAuthorizationStore
	}
	return &RelationshipAdapter{
		server: runtime.server, storeID: state.StoreID, modelID: state.ModelID, tuples: runtime.store,
		activity: activity, serverEnvironment: serverEnvironment, environmentExists: environmentExists,
	}, nil
}

// Check evaluates a permission. A false result is a normal denial; any
// dependency failure is returned as an error and never converted to allow.
func (a *RelationshipAdapter) Check(ctx context.Context, principal Principal, relation Relation, resource Resource) (bool, error) {
	// Zone resources carry opaque PowerDNS identifiers and contextual parent
	// tuples. They must be checked through CheckZone so callers cannot
	// accidentally omit the environment/zone context.
	if resource.Kind == ResourceZone {
		return false, ErrInvalidResource
	}
	if err := ctx.Err(); err != nil {
		return false, errors.Join(ErrAuthorizationStore, err)
	}
	user, err := principal.tupleValue()
	if err != nil {
		return false, err
	}
	object, err := resource.tupleValue()
	if err != nil {
		return false, err
	}
	if !validRelation(relation, resource, "check") {
		return false, ErrInvalidRelation
	}
	grants, err := credentialGrants(ctx, principal)
	if err != nil {
		return false, err
	}
	var serverID string
	if resource.Kind == ResourceServer {
		serverID = resource.ID
		environmentID, err := a.serverEnvironment(ctx, serverID)
		if err != nil || environmentID == "" {
			return false, err
		}
		// Every server role is inherited from its persisted environment.
		resource = Environment(environmentID)
		object = "environment:" + environmentID
	}
	if principal.UsesPersonalCredential() &&
		(resource.Kind != ResourceEnvironment || !credentialAllows(grants, relation, resource.ID, serverID, "")) {
		return false, nil
	}
	request := &openfgav1.CheckRequest{
		StoreId:              a.storeID,
		AuthorizationModelId: a.modelID,
		TupleKey: &openfgav1.CheckRequestTupleKey{
			User:     user,
			Relation: string(relation),
			Object:   object,
		},
		ContextualTuples: systemContext(resource, object),
	}
	response, err := a.server.Check(ctx, request)
	if err != nil {
		return false, dependencyError(err)
	}
	if response == nil {
		return false, ErrAuthorizationStore
	}
	return response.GetAllowed(), nil
}

// allowedBatchChecks returns allowed tuples in request order after validating
// the complete OpenFGA result.
func (a *RelationshipAdapter) allowedBatchChecks(ctx context.Context, checks []*openfgav1.BatchCheckItem) ([]*openfgav1.CheckRequestTupleKey, error) {
	allowed := make([]*openfgav1.CheckRequestTupleKey, 0, len(checks))
	for batch := range slices.Chunk(checks, serverconfig.DefaultMaxChecksPerBatchCheck) {
		response, err := a.server.BatchCheck(ctx, &openfgav1.BatchCheckRequest{
			StoreId: a.storeID, AuthorizationModelId: a.modelID, Checks: batch,
		})
		if err != nil {
			return nil, dependencyError(err)
		}
		results := response.GetResult()
		if len(results) != len(batch) {
			return nil, ErrAuthorizationStore
		}
		for _, check := range batch {
			result := results[check.GetCorrelationId()]
			if _, ok := result.GetCheckResult().(*openfgav1.BatchCheckSingleResult_Allowed); !ok {
				return nil, ErrAuthorizationStore
			}
			if result.GetAllowed() {
				allowed = append(allowed, check.GetTupleKey())
			}
		}
	}
	return allowed, nil
}

// Ensure records a relationship idempotently.
func (a *RelationshipAdapter) Ensure(ctx context.Context, principal Principal, relation Relation, resource Resource) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	return a.writeTuple(ctx, user, relation, resource, false)
}

// Delete removes a relationship idempotently. Missing tuples are ignored so a
// retry after a partially completed lifecycle operation is safe.
func (a *RelationshipAdapter) Delete(ctx context.Context, principal Principal, relation Relation, resource Resource) error {
	user, err := principal.tupleValue()
	if err != nil {
		return err
	}
	return a.writeTuple(ctx, user, relation, resource, true)
}

func (a *RelationshipAdapter) writeTuple(ctx context.Context, user string, relation Relation, resource Resource, deleteTuple bool) error {
	object, err := resource.tupleValue()
	if err != nil {
		return err
	}
	if !validRelation(relation, resource, "write") {
		return ErrInvalidRelation
	}
	request := &openfgav1.WriteRequest{StoreId: a.storeID, AuthorizationModelId: a.modelID}
	if deleteTuple {
		request.Deletes = &openfgav1.WriteRequestDeletes{
			TupleKeys: []*openfgav1.TupleKeyWithoutCondition{{User: user, Relation: string(relation), Object: object}},
			OnMissing: "ignore",
		}
	} else {
		request.Writes = &openfgav1.WriteRequestWrites{
			TupleKeys:   []*openfgav1.TupleKey{{User: user, Relation: string(relation), Object: object}},
			OnDuplicate: "ignore",
		}
	}
	if _, err := a.server.Write(ctx, request); err != nil {
		return dependencyError(err)
	}
	return nil
}

func (a *RelationshipAdapter) deleteRelationshipTuples(ctx context.Context, deletes []*openfgav1.TupleKeyWithoutCondition) error {
	for start := 0; start < len(deletes); start += maxAtomicRelationshipWrites {
		end := min(start+maxAtomicRelationshipWrites, len(deletes))
		if _, err := a.server.Write(ctx, &openfgav1.WriteRequest{
			StoreId: a.storeID, AuthorizationModelId: a.modelID,
			Deletes: &openfgav1.WriteRequestDeletes{TupleKeys: deletes[start:end], OnMissing: "ignore"},
		}); err != nil {
			return dependencyError(err)
		}
	}
	return nil
}

func (a *RelationshipAdapter) readTuples(ctx context.Context, user string, relation Relation, object string) ([]*openfgav1.Tuple, error) {
	result := make([]*openfgav1.Tuple, 0)
	err := a.walkTuples(ctx, storage.ReadFilter{User: user, Relation: string(relation), Object: object}, func(tuple *openfgav1.Tuple) error {
		result = append(result, tuple)
		return nil
	})
	return result, err
}

// The datastore reader supports an object-type filter even without a subject.
func (a *RelationshipAdapter) walkTuples(ctx context.Context, filter storage.ReadFilter, visit func(*openfgav1.Tuple) error) error {
	if err := ctx.Err(); err != nil {
		return dependencyError(err)
	}
	iterator, err := a.tuples.Read(ctx, a.storeID, filter, storage.ReadOptions{})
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
		if err := visit(tuple); err != nil {
			return err
		}
	}
}

func parsePrincipalTuple(value string) (Principal, error) {
	separator := strings.IndexByte(value, ':')
	if separator <= 0 || separator == len(value)-1 {
		return Principal{}, ErrInvalidPrincipal
	}
	kind := PrincipalKind(value[:separator])
	id := value[separator+1:]
	if kind == PrincipalGroup {
		if !strings.HasSuffix(id, "#member") {
			return Principal{}, ErrInvalidPrincipal
		}
		id = strings.TrimSuffix(id, "#member")
	}
	principal := Principal{Kind: kind, ID: id}
	if _, err := principal.tupleValue(); err != nil {
		return Principal{}, err
	}
	return principal, nil
}

func dependencyError(err error) error {
	if errors.Is(err, context.Canceled) {
		return errors.Join(ErrAuthorizationStore, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(ErrAuthorizationStore, context.DeadlineExceeded)
	}
	return ErrAuthorizationStore
}
