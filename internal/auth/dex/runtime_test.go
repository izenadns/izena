package dex

import (
	"context"
	"errors"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
)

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
	if runtime.currentIssuer() != nil || !native.closed {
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

type closingIssuerStore struct {
	dexstorage.Storage
	release chan struct{}
	closed  chan struct{}
}

func (s closingIssuerStore) Close() error {
	<-s.release
	close(s.closed)
	return nil
}

func TestRuntimeCloseBoundsWaitForNativeStorage(t *testing.T) {
	store := closingIssuerStore{release: make(chan struct{}), closed: make(chan struct{})}
	runtime := &Runtime{}
	runtime.active.Store(&runningIssuer{store: store, stop: func() {}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan error, 1)
	go func() { done <- runtime.Close(ctx) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || runtime.currentIssuer() != nil {
			t.Errorf("Close() = %v, want cancellation and an unpublished issuer", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("canceled close waited for native storage")
	}
	close(store.release)
	select {
	case <-store.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation skipped native storage cleanup")
	}
	if err := runtime.Close(t.Context()); err != nil {
		t.Fatalf("repeated Close() = %v", err)
	}
}
