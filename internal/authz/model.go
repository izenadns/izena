package authz

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"strings"

	"github.com/oklog/ulid/v2"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/language/pkg/go/transformer"
	"github.com/openfga/openfga/pkg/storage"
	"google.golang.org/protobuf/proto"
)

//go:embed model.fga
var modelSource string

const (
	storeName    = "izena"
	stateStoreID = "openfga_store_id"
	pendingStore = "pending:"
)

var ErrBootstrap = errors.New("authorization bootstrap failed")

// stateStore anchors the OpenFGA store across restarts.
type stateStore interface {
	LoadStates(context.Context, ...string) (map[string][]byte, error)
	SaveState(context.Context, string, []byte) error
	HasBootstrapData(context.Context) (bool, error)
}

type modelState struct {
	storeID string
	modelID string
}

// bootstrap creates or reuses the OpenFGA store and policy model while
// Runtime.Start holds the shared startup lock.
func bootstrap(ctx context.Context, adapter *RelationshipAdapter, state stateStore) (modelState, error) {
	definition, err := transformer.TransformDSLToProto(modelSource)
	if err != nil {
		return modelState{}, fmt.Errorf("%w: parse model", ErrBootstrap)
	}

	values, err := state.LoadStates(ctx, stateStoreID)
	if err != nil {
		return modelState{}, fmt.Errorf("%w: load store", ErrBootstrap)
	}
	anchor, anchored := values[stateStoreID]
	id, pending := strings.CutPrefix(string(anchor), pendingStore)
	if !anchored || pending {
		// An established installation must never acquire a new store after
		// losing its anchor. Only a fresh installation can reserve a store.
		if active, err := state.HasBootstrapData(ctx); err != nil || active {
			return modelState{}, fmt.Errorf("%w: missing store anchor", ErrBootstrap)
		}
	}
	if !anchored {
		// Store names aren't unique. Reserve the ID on the lock owner
		// before OpenFGA can write on a different connection.
		id, pending = ulid.Make().String(), true
		if err := state.SaveState(ctx, stateStoreID, []byte(pendingStore+id)); err != nil {
			return modelState{}, fmt.Errorf("%w: reserve store", ErrBootstrap)
		}
	}
	result := modelState{storeID: id}
	fresh, err := adapter.ensureStore(ctx, id, pending)
	if err != nil {
		return modelState{}, fmt.Errorf("%w: resolve store", ErrBootstrap)
	}

	if !fresh {
		latest, err := adapter.datastore.FindLatestAuthorizationModel(ctx, result.storeID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			return modelState{}, fmt.Errorf("%w: read latest model", ErrBootstrap)
		}
		// Reuse the installed ID when the embedded model is already current.
		definition.Id = latest.GetId()
		if proto.Equal(definition, latest) {
			result.modelID = definition.Id
		}
	}
	if result.modelID == "" {
		created, err := adapter.server.WriteAuthorizationModel(ctx, &openfgav1.WriteAuthorizationModelRequest{
			StoreId:         result.storeID,
			SchemaVersion:   definition.GetSchemaVersion(),
			TypeDefinitions: definition.GetTypeDefinitions(),
			Conditions:      definition.GetConditions(),
		})
		if err != nil {
			return modelState{}, fmt.Errorf("%w: write model", ErrBootstrap)
		}
		result.modelID = created.GetAuthorizationModelId()
	}
	if pending && state.SaveState(ctx, stateStoreID, []byte(result.storeID)) != nil {
		return modelState{}, fmt.Errorf("%w: persist store", ErrBootstrap)
	}
	return result, nil
}

// Only a pending store may be created. A replica finishing after lock loss
// and its successor can race to insert the same reserved ID.
func (a *RelationshipAdapter) ensureStore(ctx context.Context, id string, pending bool) (bool, error) {
	parsed, err := ulid.ParseStrict(id)
	if err != nil || parsed.IsZero() || parsed.String() != id {
		return false, ErrBootstrap
	}
	store, err := a.datastore.GetStore(ctx, id)
	fresh := false
	if pending && errors.Is(err, storage.ErrNotFound) {
		store, err = a.datastore.CreateStore(ctx, &openfgav1.Store{Id: id, Name: storeName})
		fresh = err == nil
		if errors.Is(err, storage.ErrCollision) {
			store, err = a.datastore.GetStore(ctx, id)
		}
	}
	if err != nil || store.GetId() != id || store.GetName() != storeName {
		return false, ErrBootstrap
	}
	return fresh, nil
}
