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
	anchor       []byte
	active       bool
	failFinalize bool
}

func (s *memoryState) LoadStates(context.Context, ...string) (map[string][]byte, error) {
	if s.anchor == nil {
		return nil, nil
	}
	return map[string][]byte{stateStoreID: slices.Clone(s.anchor)}, nil
}

func (s *memoryState) SaveState(_ context.Context, _ string, value []byte) error {
	if s.failFinalize && s.anchor != nil {
		return errors.New("state write failed")
	}
	s.anchor = slices.Clone(value)
	return nil
}

func (s *memoryState) HasBootstrapData(context.Context) (bool, error) {
	return s.active, nil
}

func TestBootstrapRejectsMissingStoreOrAnchor(t *testing.T) {
	ctx := t.Context()
	adapter, err := newStorage(memory.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adapter.server.Close)
	state := &memoryState{}
	result, err := bootstrap(ctx, adapter, state)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.server.DeleteStore(ctx, &openfgav1.DeleteStoreRequest{StoreId: result.storeID}); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap(ctx, adapter, state); !errors.Is(err, ErrBootstrap) {
		t.Fatalf("bootstrap() = %v, want missing anchored store to fail", err)
	}
	state.active = true
	for _, anchor := range []string{"", pendingStore + result.storeID} {
		state.anchor = nil
		if anchor != "" {
			state.anchor = []byte(anchor)
		}
		if _, err := bootstrap(ctx, adapter, state); !errors.Is(err, ErrBootstrap) || string(state.anchor) != anchor {
			t.Fatalf("bootstrap() = %v, must not replace an established installation's store", err)
		}
	}
}

type interruptedCreation struct {
	storage.OpenFGADatastore
	takeOver func()
}

func (s interruptedCreation) CreateStore(ctx context.Context, store *openfgav1.Store) (*openfgav1.Store, error) {
	s.takeOver()
	return s.OpenFGADatastore.CreateStore(ctx, store)
}

func TestBootstrapSharesReservationAfterLockLoss(t *testing.T) {
	ctx := t.Context()
	state := &memoryState{}
	successor, err := newStorage(memory.New())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(successor.server.Close)
	// Complete the successor's bootstrap while the first insert is in flight.
	var winner modelState
	first, err := newStorage(interruptedCreation{successor.datastore, func() {
		var err error
		winner, err = bootstrap(ctx, successor, state)
		if err != nil {
			t.Fatal(err)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(first.server.Close)
	result, err := bootstrap(ctx, first, state)
	if err != nil || result != winner || result.storeID != string(state.anchor) {
		t.Fatalf("interrupted bootstrap = %+v, %v, successor = %+v", result, err, winner)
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
	state := &memoryState{failFinalize: true}
	if _, err := bootstrap(ctx, adapter, state); !errors.Is(err, ErrBootstrap) || probe.lists != 0 || probe.reads != 0 || len(probe.writes) != 1 {
		t.Fatalf("fresh bootstrap = %v, %d history reads, %d latest model reads, %d writes", err, probe.lists, probe.reads, len(probe.writes))
	}
	first := probe.writes[0]
	if string(state.anchor) != "pending:"+first.storeID {
		t.Fatal("interrupted bootstrap did not keep its store reservation")
	}
	state.failFinalize = false
	result, err := bootstrap(ctx, adapter, state)
	if err != nil || result != first || string(state.anchor) != result.storeID || probe.lists != 0 || probe.reads != 1 || len(probe.writes) != 1 {
		t.Fatalf("recovered bootstrap = %+v, %v, %d history reads, %d latest model reads, %d writes", result, err, probe.lists, probe.reads, len(probe.writes))
	}
}
