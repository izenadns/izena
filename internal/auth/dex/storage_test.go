package dex

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db/connection"
)

func TestPostgresConfigMapsTLS(t *testing.T) {
	location, err := connection.ParseURL("postgres://alice@example.test:5433/app?sslmode=verify-full&sslrootcert=/certs/root%20CA&sslcert=/certs/c+1&sslkey=/certs/key%2B1")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := postgresConfig(location.PostgresURL)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Database != "app" || cfg.User != "alice" || cfg.Password != "" || cfg.Host != "example.test" || cfg.Port != 5433 {
		t.Fatal("unexpected native database settings")
	}
	if cfg.SSL.Mode != "verify-full" || cfg.SSL.CAFile != "/certs/root CA" || cfg.SSL.CertFile != "/certs/c+1" || cfg.SSL.KeyFile != "/certs/key+1" {
		t.Fatal("unexpected native TLS settings")
	}
}

func TestStorageFormattingDoesNotExposeDatabaseURL(t *testing.T) {
	secret := uuid.NewString()
	runtime, err := NewRuntime("postgres://alice:"+secret+"@example.test/app", time.Minute, memoryLocker{}, "https://app.example.test", testIssuerMasterKey(t), config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: time.Hour, LoginStateTimeout: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if strings.Contains(fmt.Sprintf(format, runtime), secret) {
			t.Fatalf("format %q disclosed the database password", format)
		}
	}
}

func TestPostgresConnectionTimeoutAccountsForLockWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const budget = 10 * time.Second
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		time.Sleep(8500 * time.Millisecond)
		if got := postgresConnectionTimeout(ctx, budget); got != 2 {
			t.Fatalf("connection timeout after waiting for the lock = %d seconds, want 2", got)
		}
	})
}

func TestStorageForRejectsUnsupportedURL(t *testing.T) {
	for _, value := range []string{
		"", "sqlite://file.db", "postgres:///missing-host", "postgres://host/", "postgres://host/db/extra",
		"postgres://host:65536/app", "postgres://host/app?port=5432",
	} {
		if _, _, err := storageFor(value, time.Second, slog.Default()); !errors.Is(err, ErrInvalidDatabaseURL) {
			t.Errorf("storageFor(%q) error = %v, want ErrInvalidDatabaseURL", value, err)
		}
	}
}

type closeTrackingStorage struct {
	dexstorage.Storage
	closed bool
}

func (s *closeTrackingStorage) Close() error {
	s.closed = true
	return s.Storage.Close()
}

func TestRuntimeStartCancellationWaitsForDexStorage(t *testing.T) {
	openStarted := make(chan struct{})
	releaseOpen := make(chan struct{})
	backend := &closeTrackingStorage{Storage: memory.New(slog.Default())}
	runtime := newMemoryIssuer(t)
	runtime.openStorage = func(context.Context) (dexstorage.Storage, error) {
		close(openStarted)
		<-releaseOpen
		return backend, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() { startDone <- runtime.Start(ctx) }()
	<-openStarted
	cancel()
	select {
	case err := <-startDone:
		t.Fatalf("Start() returned while upstream open was blocked: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseOpen)
	select {
	case err := <-startDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Start() error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Start() did not finish after upstream open completed")
	}
	if !backend.closed {
		t.Fatal("canceled startup did not close the unpublished upstream storage")
	}
	if runtime.currentIssuer() != nil {
		t.Fatal("canceled storage startup published the issuer")
	}
}
