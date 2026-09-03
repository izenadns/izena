package authz

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/izenadns/izena/internal/db"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"github.com/openfga/language/pkg/go/transformer"
	"google.golang.org/protobuf/proto"
)

type memoryState struct {
	mu     sync.Mutex
	values map[string][]byte
}

type failingMemoryState struct {
	*memoryState
	failKey string
}

func (s *failingMemoryState) SaveState(ctx context.Context, key string, value []byte) error {
	if key == s.failKey {
		return errors.New("state write failed")
	}
	return s.memoryState.SaveState(ctx, key, value)
}

func newMemoryState() *memoryState {
	return &memoryState{values: make(map[string][]byte)}
}

func (s *memoryState) LoadState(_ context.Context, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	value, ok := s.values[key]
	if !ok {
		return nil, db.ErrSystemStateNotFound
	}
	return append([]byte(nil), value...), nil
}

func (s *memoryState) SaveState(_ context.Context, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = append([]byte(nil), value...)
	return nil
}

func TestBootstrapCreatesAndThenReusesModelState(t *testing.T) {
	runtime, err := newMemoryStorage(context.Background())
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	defer runtime.close()
	state := newMemoryState()
	first, err := bootstrap(context.Background(), runtime, state)
	if err != nil {
		t.Fatalf("first bootstrap() error = %v", err)
	}
	if first.StoreID == "" || first.ModelID == "" {
		t.Fatalf("first bootstrap() = %+v, want durable identifiers", first)
	}
	second, err := bootstrap(context.Background(), runtime, state)
	if err != nil {
		t.Fatalf("second bootstrap() error = %v", err)
	}
	if second != first {
		t.Fatalf("second bootstrap() = %+v, want %+v", second, first)
	}
}

func TestBootstrapRejectsChangedModelAndPreservesTuples(t *testing.T) {
	runtime, err := newMemoryStorage(context.Background())
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	defer runtime.close()
	state := newMemoryState()
	definition, err := loadModelDefinition()
	if err != nil {
		t.Fatalf("loadModelDefinition() error = %v", err)
	}
	createdStore, err := runtime.server.CreateStore(context.Background(), &openfgav1.CreateStoreRequest{Name: storeName})
	if err != nil {
		t.Fatalf("CreateStore() error = %v", err)
	}
	different := proto.Clone(definition).(*openfgav1.AuthorizationModel)
	different.TypeDefinitions = append(different.TypeDefinitions, &openfgav1.TypeDefinition{Type: "different_marker"})
	createdModel, err := runtime.server.WriteAuthorizationModel(context.Background(), &openfgav1.WriteAuthorizationModelRequest{
		StoreId:         createdStore.GetId(),
		SchemaVersion:   different.GetSchemaVersion(),
		TypeDefinitions: different.GetTypeDefinitions(),
		Conditions:      different.GetConditions(),
	})
	if err != nil {
		t.Fatalf("WriteAuthorizationModel() error = %v", err)
	}
	_, err = runtime.server.Write(context.Background(), &openfgav1.WriteRequest{
		StoreId: createdStore.GetId(), AuthorizationModelId: createdModel.GetAuthorizationModelId(),
		Writes: &openfgav1.WriteRequestWrites{TupleKeys: []*openfgav1.TupleKey{{
			User: "user:different", Relation: string(RelationViewer), Object: "environment:environment-1",
		}}},
	})
	if err != nil {
		t.Fatalf("Write() different tuple error = %v", err)
	}
	state.values[stateStoreID] = []byte(createdStore.GetId())
	_, err = bootstrapLocked(context.Background(), runtime, state, definition)
	if !errors.Is(err, ErrModelMismatch) {
		t.Fatalf("bootstrapLocked() = %v, want ErrModelMismatch", err)
	}
	read, err := runtime.server.Read(context.Background(), &openfgav1.ReadRequest{
		StoreId:  createdStore.GetId(),
		TupleKey: &openfgav1.ReadRequestTupleKey{User: "user:different", Relation: string(RelationViewer), Object: "environment:environment-1"},
	})
	if err != nil {
		t.Fatalf("Read() unchanged tuple error = %v", err)
	}
	if len(read.GetTuples()) != 1 {
		t.Fatalf("Read() unchanged tuple count = %d, want 1", len(read.GetTuples()))
	}
}

func TestBootstrapReusesMatchingModelWithAnotherVersion(t *testing.T) {
	runtime, err := newMemoryStorage(context.Background())
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	defer runtime.close()
	state := newMemoryState()
	first, err := bootstrap(context.Background(), runtime, state)
	if err != nil {
		t.Fatalf("first bootstrap() error = %v", err)
	}
	definition, err := loadModelDefinition()
	if err != nil {
		t.Fatalf("loadModelDefinition() error = %v", err)
	}
	changed := proto.Clone(definition).(*openfgav1.AuthorizationModel)
	changed.TypeDefinitions = append(changed.TypeDefinitions, &openfgav1.TypeDefinition{Type: "unexpected"})
	_, err = runtime.server.WriteAuthorizationModel(context.Background(), &openfgav1.WriteAuthorizationModelRequest{
		StoreId:         first.StoreID,
		SchemaVersion:   changed.GetSchemaVersion(),
		TypeDefinitions: changed.GetTypeDefinitions(),
		Conditions:      changed.GetConditions(),
	})
	if err != nil {
		t.Fatalf("WriteAuthorizationModel() error = %v", err)
	}
	second, err := bootstrap(context.Background(), runtime, state)
	if err != nil || second != first {
		t.Fatalf("bootstrap() = %+v, %v; want the matching model %+v", second, err, first)
	}
}

func TestBootstrapRejectsAnchoredStoreWithoutModel(t *testing.T) {
	ctx := t.Context()
	runtime, err := newMemoryStorage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.close()
	store, err := runtime.server.CreateStore(ctx, &openfgav1.CreateStoreRequest{Name: storeName})
	if err != nil {
		t.Fatal(err)
	}
	state := newMemoryState()
	state.values[stateStoreID] = []byte(store.GetId())
	if _, err := bootstrap(ctx, runtime, state); !errors.Is(err, ErrModelMismatch) {
		t.Fatalf("bootstrap() = %v, want ErrModelMismatch", err)
	}
	if _, err := runtime.server.DeleteStore(ctx, &openfgav1.DeleteStoreRequest{StoreId: store.GetId()}); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap(ctx, runtime, state); !errors.Is(err, ErrBootstrap) {
		t.Fatalf("bootstrap() = %v, want missing anchored store to fail", err)
	}
}

func TestBootstrapReusesModelAfterCommentChanges(t *testing.T) {
	runtime, err := newMemoryStorage(context.Background())
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	defer runtime.close()
	state := newMemoryState()
	first, err := bootstrap(context.Background(), runtime, state)
	if err != nil {
		t.Fatalf("first bootstrap() error = %v", err)
	}
	definition, err := transformer.TransformDSLToProto("# comment-only change\n" + modelSource)
	if err != nil {
		t.Fatal(err)
	}
	second, err := bootstrapLocked(context.Background(), runtime, state, definition)
	if err != nil {
		t.Fatalf("bootstrapLocked() after comment change error = %v", err)
	}
	if second != first {
		t.Fatalf("bootstrapLocked() after comment change = %+v, want %+v", second, first)
	}
}

func TestBootstrapReconcilesExternalResourcesAfterStateWriteFailure(t *testing.T) {
	runtime, err := newMemoryStorage(context.Background())
	if err != nil {
		t.Fatalf("newMemoryStorage() error = %v", err)
	}
	defer runtime.close()
	state := &failingMemoryState{memoryState: newMemoryState(), failKey: stateStoreID}
	if _, err := bootstrap(context.Background(), runtime, state); err == nil {
		t.Fatal("first bootstrap() error = nil, want state failure")
	}
	state.failKey = ""
	result, err := bootstrap(context.Background(), runtime, state)
	if err != nil {
		t.Fatalf("reconciled bootstrap() error = %v", err)
	}
	if result.StoreID == "" || result.ModelID == "" {
		t.Fatalf("reconciled bootstrap() = %+v, want durable identifiers", result)
	}
	stores, err := runtime.server.ListStores(context.Background(), &openfgav1.ListStoresRequest{Name: storeName})
	if err != nil {
		t.Fatalf("ListStores() error = %v", err)
	}
	if len(stores.GetStores()) != 1 {
		t.Fatalf("stores named %q = %d, want 1", storeName, len(stores.GetStores()))
	}
}
