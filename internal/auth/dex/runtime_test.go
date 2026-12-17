package dex

import (
	"context"
	"errors"
	"testing"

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
