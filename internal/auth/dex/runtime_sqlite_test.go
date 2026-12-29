package dex

import (
	"context"
	"log/slog"
	"net/url"
	"testing"
	"time"
)

func TestSQLiteCloseJoinsNativeStorageEvenWhenCanceled(t *testing.T) {
	runtime := newMemoryIssuer(t)
	location := url.URL{Scheme: "file", Path: t.TempDir()}
	_, synchronousClose, err := storageFor(location.String(), time.Second, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	runtime.synchronousClose = synchronousClose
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
	cancel()
	if err := runtime.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !native.closed {
		t.Fatal("cancellation skipped native storage cleanup")
	}
	if runtime.currentIssuer() != nil || runtime.Ready(t.Context()) {
		t.Fatal("stopped issuer is still published")
	}
}
