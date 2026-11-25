package dex

import (
	"context"
	"errors"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
)

func TestRuntimeCloseUnpublishesAndClosesDexEvenWhenCanceled(t *testing.T) {
	runtime := newMemoryIssuer(t)
	started, done := make(chan struct{}), make(chan struct{})
	runtime.application = memoryLocker{cleanup: func(ctx context.Context, _ time.Time) error {
		close(started)
		defer close(done)
		<-ctx.Done()
		return ctx.Err()
	}}
	store, err := runtime.openStorage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	native := &closeTrackingStorage{Storage: store}
	runtime.openStorage = fixedIssuerStore(native)
	t.Cleanup(func() { _ = runtime.Close(context.Background()) })
	if err := runtime.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wrapped := runtime.currentIssuer().store
	go func() { _, _ = wrapped.GarbageCollect(ctx, time.Now()) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("Dex garbage collection did not call the application cleanup")
	}
	cancel()
	if err := runtime.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	default:
		t.Fatal("shutdown did not join authentication metadata cleanup")
	}
	if !native.closed {
		t.Fatal("cancellation skipped native storage cleanup")
	}
	if _, err := runtime.Handler(); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Handler() after close = %v, want ErrIssuerUnavailable", err)
	}
	if err := runtime.Close(t.Context()); err != nil {
		t.Fatalf("repeated Close() = %v", err)
	}
}

func TestRuntimeCanceledAtSigningKeyProbeClosesUnpublishedIssuer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runtime := newMemoryIssuer(t)
	store, err := runtime.openStorage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	native := &closeTrackingStorage{Storage: store}
	runtime.openStorage = fixedIssuerStore(signingProbeStorage{Storage: native, cancel: cancel})
	if err := runtime.Start(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Start() = %v, want context cancellation", err)
	}
	if _, err := runtime.Handler(); !errors.Is(err, ErrIssuerUnavailable) || !native.closed {
		t.Fatal("canceled startup published the issuer or left Dex storage open")
	}
}

type signingProbeStorage struct {
	dexstorage.Storage
	cancel context.CancelFunc
}

func (s signingProbeStorage) GetKeys(ctx context.Context) (dexstorage.Keys, error) {
	keys, err := s.Storage.GetKeys(ctx)
	if ctx.Done() != nil && err == nil {
		s.cancel()
	}
	return keys, err
}
