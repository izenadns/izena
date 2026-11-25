package authz

import (
	"context"
	"errors"
	"slices"
	"testing"

	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/storage/memory"
)

type memoryState struct {
	anchor  []byte
	saveErr error
}

func (s *memoryState) LoadStates(context.Context, ...string) (map[string][]byte, error) {
	if s.anchor == nil {
		return nil, nil
	}
	return map[string][]byte{stateStoreID: slices.Clone(s.anchor)}, nil
}

func (s *memoryState) SaveState(_ context.Context, _ string, value []byte) error {
	if s.saveErr != nil {
		return s.saveErr
	}
	s.anchor = slices.Clone(value)
	return nil
}

func TestBootstrapRecoversNamedStoreAndRejectsMissingAnchorTarget(t *testing.T) {
	ctx := t.Context()
	adapter, err := newMemoryStorage()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.server.Close)
	store, err := adapter.server.CreateStore(ctx, &openfgav1.CreateStoreRequest{Name: storeName})
	if err != nil {
		t.Fatal(err)
	}
	state := &memoryState{}
	result, err := bootstrap(ctx, adapter, state)
	if err != nil || result.storeID != store.GetId() || result.modelID == "" || string(state.anchor) != store.GetId() {
		t.Fatalf("recovering an empty named store = %+v, %v", result, err)
	}
	if _, err := adapter.server.DeleteStore(ctx, &openfgav1.DeleteStoreRequest{StoreId: store.GetId()}); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap(ctx, adapter, state); !errors.Is(err, ErrBootstrap) {
		t.Fatalf("bootstrap() = %v, want missing anchored store to fail", err)
	}
}

type modelStartupProbe struct {
	storage.OpenFGADatastore
	lists  int
	reads  int
	writes []modelState
}

func (p *modelStartupProbe) ReadAuthorizationModels(ctx context.Context, id string, options storage.ReadAuthorizationModelsOptions) ([]*openfgav1.AuthorizationModel, string, error) {
	p.lists++
	return p.OpenFGADatastore.ReadAuthorizationModels(ctx, id, options)
}

func (p *modelStartupProbe) FindLatestAuthorizationModel(ctx context.Context, id string) (*openfgav1.AuthorizationModel, error) {
	p.reads++
	return p.OpenFGADatastore.FindLatestAuthorizationModel(ctx, id)
}

func (p *modelStartupProbe) WriteAuthorizationModel(ctx context.Context, id string, model *openfgav1.AuthorizationModel) error {
	if err := p.OpenFGADatastore.WriteAuthorizationModel(ctx, id, model); err != nil {
		return err
	}
	p.writes = append(p.writes, modelState{storeID: id, modelID: model.GetId()})
	return nil
}

func TestBootstrapReusesModelAfterAnchorWriteFailure(t *testing.T) {
	ctx := t.Context()
	probe := &modelStartupProbe{OpenFGADatastore: memory.New()}
	adapter, err := newStorage(probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.server.Close)
	state := &memoryState{saveErr: errors.New("state write failed")}
	if _, err := bootstrap(ctx, adapter, state); !errors.Is(err, ErrBootstrap) || probe.lists != 0 || probe.reads != 0 || len(probe.writes) != 1 {
		t.Fatalf("fresh bootstrap = %v, %d history reads, %d latest model reads, %d writes", err, probe.lists, probe.reads, len(probe.writes))
	}
	first := probe.writes[0]
	state.saveErr = nil
	result, err := bootstrap(ctx, adapter, state)
	if err != nil || result != first || string(state.anchor) != result.storeID || probe.lists != 0 || probe.reads != 1 || len(probe.writes) != 1 {
		t.Fatalf("recovered bootstrap = %+v, %v, %d history reads, %d latest model reads, %d writes", result, err, probe.lists, probe.reads, len(probe.writes))
	}
}
