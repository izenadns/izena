package authz

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/izenadns/izena/internal/db"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/language/pkg/go/transformer"
	openfgaserver "github.com/openfga/openfga/pkg/server"
	"google.golang.org/protobuf/proto"
)

//go:embed model.fga
var modelSource string

const (
	storeName    = "izena"
	stateStoreID = "openfga_store_id"
)

var (
	ErrStateNotFound = errors.New("authorization state is incomplete")
	ErrModelMismatch = errors.New("authorization model has changed")
	ErrBootstrap     = errors.New("authorization bootstrap failed")
)

// StateStore anchors the OpenFGA store across restarts. Missing keys return
// db.ErrSystemStateNotFound.
type StateStore interface {
	LoadState(context.Context, string) ([]byte, error)
	SaveState(context.Context, string, []byte) error
}

// ModelState identifies the durable OpenFGA resources used by Izena.
type ModelState struct {
	StoreID string
	ModelID string
}

// bootstrap creates or reuses the OpenFGA store and policy model while
// Runtime.Start holds the shared PostgreSQL startup lock.
func bootstrap(ctx context.Context, runtime *Storage, state StateStore) (ModelState, error) {
	if runtime == nil || runtime.server == nil || state == nil {
		return ModelState{}, ErrBootstrap
	}
	definition, err := loadModelDefinition()
	if err != nil {
		return ModelState{}, err
	}
	return bootstrapLocked(ctx, runtime, state, definition)
}

func loadModelDefinition() (*openfgav1.AuthorizationModel, error) {
	model, err := transformer.TransformDSLToProto(modelSource)
	if err != nil {
		return nil, fmt.Errorf("%w: parse model", ErrBootstrap)
	}
	return model, nil
}

func bootstrapLocked(ctx context.Context, runtime *Storage, state StateStore, definition *openfgav1.AuthorizationModel) (ModelState, error) {
	server := runtime.server
	anchor, err := state.LoadState(ctx, stateStoreID)
	anchored := err == nil
	if err != nil && !errors.Is(err, db.ErrSystemStateNotFound) {
		return ModelState{}, fmt.Errorf("%w: load store", ErrBootstrap)
	}

	storeID := string(anchor)
	if anchored {
		if storeID == "" {
			return ModelState{}, ErrStateNotFound
		}
		if _, err := server.GetStore(ctx, &openfgav1.GetStoreRequest{StoreId: storeID}); err != nil {
			return ModelState{}, fmt.Errorf("%w: read anchored store", ErrBootstrap)
		}
	} else {
		storeID, err = findStore(ctx, server)
		if err != nil {
			return ModelState{}, fmt.Errorf("%w: find store", ErrBootstrap)
		}
		if storeID == "" {
			created, err := server.CreateStore(ctx, &openfgav1.CreateStoreRequest{Name: storeName})
			if err != nil {
				return ModelState{}, fmt.Errorf("%w: create store", ErrBootstrap)
			}
			storeID = created.GetId()
			if storeID == "" {
				return ModelState{}, fmt.Errorf("%w: OpenFGA returned an empty store ID", ErrBootstrap)
			}
		}
	}

	modelID, err := findModel(ctx, server, storeID, definition)
	if err != nil {
		return ModelState{}, err
	}
	if modelID == "" {
		if anchored {
			return ModelState{}, ErrModelMismatch
		}
		modelID, err = installModel(ctx, server, storeID, definition)
		if err != nil {
			return ModelState{}, err
		}
	}
	if !anchored {
		if err := state.SaveState(ctx, stateStoreID, []byte(storeID)); err != nil {
			return ModelState{}, fmt.Errorf("%w: persist store", ErrBootstrap)
		}
	}
	return ModelState{StoreID: storeID, ModelID: modelID}, nil
}

func findStore(ctx context.Context, server *openfgaserver.Server) (string, error) {
	var stores []*openfgav1.Store
	token := ""
	for {
		response, err := server.ListStores(ctx, &openfgav1.ListStoresRequest{Name: storeName, ContinuationToken: token})
		if err != nil {
			return "", err
		}
		stores = append(stores, response.GetStores()...)
		token = response.GetContinuationToken()
		if token == "" {
			break
		}
	}
	if len(stores) > 1 {
		return "", fmt.Errorf("multiple stores named %q", storeName)
	}
	if len(stores) == 0 {
		return "", nil
	}
	return stores[0].GetId(), nil
}

func findModel(ctx context.Context, server *openfgaserver.Server, storeID string, definition *openfgav1.AuthorizationModel) (string, error) {
	hasModels := false
	token := ""
	for {
		response, err := server.ReadAuthorizationModels(ctx, &openfgav1.ReadAuthorizationModelsRequest{StoreId: storeID, ContinuationToken: token})
		if err != nil {
			return "", fmt.Errorf("%w: list models", ErrBootstrap)
		}
		for _, model := range response.GetAuthorizationModels() {
			hasModels = true
			if model.GetId() != "" && modelMatches(model, definition) {
				return model.GetId(), nil
			}
		}
		token = response.GetContinuationToken()
		if token == "" {
			break
		}
	}
	if hasModels {
		return "", ErrModelMismatch
	}
	return "", nil
}

func installModel(ctx context.Context, server *openfgaserver.Server, storeID string, definition *openfgav1.AuthorizationModel) (string, error) {
	created, err := server.WriteAuthorizationModel(ctx, &openfgav1.WriteAuthorizationModelRequest{
		StoreId:         storeID,
		SchemaVersion:   definition.GetSchemaVersion(),
		TypeDefinitions: definition.GetTypeDefinitions(),
		Conditions:      definition.GetConditions(),
	})
	if err != nil {
		return "", fmt.Errorf("%w: write model", ErrBootstrap)
	}
	modelID := created.GetAuthorizationModelId()
	if modelID == "" {
		return "", fmt.Errorf("%w: OpenFGA returned an empty model ID", ErrBootstrap)
	}
	return modelID, nil
}

func modelMatches(stored, definition *openfgav1.AuthorizationModel) bool {
	if stored == nil || definition == nil {
		return false
	}
	return proto.Equal(
		&openfgav1.AuthorizationModel{SchemaVersion: stored.GetSchemaVersion(), TypeDefinitions: stored.GetTypeDefinitions(), Conditions: stored.GetConditions()},
		&openfgav1.AuthorizationModel{SchemaVersion: definition.GetSchemaVersion(), TypeDefinitions: definition.GetTypeDefinitions(), Conditions: definition.GetConditions()},
	)
}
