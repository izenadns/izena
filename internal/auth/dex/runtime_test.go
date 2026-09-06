package dex

import (
	"context"
	"errors"
	"testing"
)

func TestRuntimeCloseStopsAuthenticationAndStorage(t *testing.T) {
	runtime := newMemoryIssuer(t)
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ready, err := runtime.Ready(t.Context()); !ready || err != nil {
		t.Fatal("started authentication runtime is not ready")
	}
	if err := runtime.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ready, err := runtime.Ready(t.Context()); ready || err != nil {
		t.Fatal("closed authentication runtime is ready")
	}
	if _, err := runtime.Handler(); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Handler() after close = %v, want ErrIssuerUnavailable", err)
	}
	if err := runtime.withClientSecret(func([]byte) error {
		t.Fatal("closed authentication runtime supplied its client secret")
		return nil
	}); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("withClientSecret() after close = %v, want ErrIssuerUnavailable", err)
	}
	if _, err := runtime.storage.storeBackend(); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("storage after close = %v, want ErrStorageUnavailable", err)
	}
	if err := runtime.Close(t.Context()); err != nil {
		t.Fatalf("repeated Close() = %v", err)
	}
}
