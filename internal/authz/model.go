package authz

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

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
)

var ErrBootstrap = errors.New("authorization bootstrap failed")

// stateStore anchors the OpenFGA store across restarts.
type stateStore interface {
	LoadStates(context.Context, ...string) (map[string][]byte, error)
	SaveState(context.Context, string, []byte) error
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
	anchor, anchored := values[stateStoreID]
	result := modelState{storeID: string(anchor)}
	server := adapter.server
	fresh := false
	switch {
	case err == nil && anchored:
		_, err = server.GetStore(ctx, &openfgav1.GetStoreRequest{StoreId: result.storeID})
	case err == nil:
		var response *openfgav1.ListStoresResponse
		response, err = server.ListStores(ctx, &openfgav1.ListStoresRequest{Name: storeName})
		switch stores := response.GetStores(); {
		case len(stores) > 1:
			return modelState{}, fmt.Errorf("%w: multiple stores named %q", ErrBootstrap, storeName)
		case len(stores) == 1:
			result.storeID = stores[0].GetId()
		case err == nil:
			created, createErr := server.CreateStore(ctx, &openfgav1.CreateStoreRequest{Name: storeName})
			result.storeID, err, fresh = created.GetId(), createErr, true
		}
	}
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
		created, err := server.WriteAuthorizationModel(ctx, &openfgav1.WriteAuthorizationModelRequest{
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
	if !anchored && state.SaveState(ctx, stateStoreID, []byte(result.storeID)) != nil {
		return modelState{}, fmt.Errorf("%w: persist store", ErrBootstrap)
	}
	return result, nil
}
