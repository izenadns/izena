package dex

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	dexsql "github.com/dexidp/dex/storage/sql"
	"github.com/google/uuid"
)

func TestPostgresConfigMapsURLWithoutExposingCredentials(t *testing.T) {
	config, err := postgresConfig("postgres://alice@example.test:5433/izena?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem", 1500*time.Millisecond)
	if err != nil {
		t.Fatalf("postgresConfig() error = %v", err)
	}
	if config.Database != "izena" || config.User != "alice" || config.Password != "" || config.Host != "example.test" || config.Port != 5433 {
		t.Fatalf("unexpected database mapping: database=%q user=%q host=%q port=%d", config.Database, config.User, config.Host, config.Port)
	}
	if config.SSL.Mode != "verify-full" || config.SSL.CAFile != "/etc/ssl/ca.pem" {
		t.Fatalf("unexpected TLS config: %+v", config.SSL)
	}
	if config.ConnectionTimeout != 2 {
		t.Fatalf("connection timeout = %d, want 2 seconds", config.ConnectionTimeout)
	}
}

func TestStorageFormattingDoesNotExposeDatabaseURL(t *testing.T) {
	secret := uuid.NewString()
	storage, err := NewStorage("postgres://alice:"+secret+"@example.test/izena", time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if got := fmt.Sprintf(format, storage); strings.Contains(got, secret) {
			t.Fatalf("format %q leaked database password: %s", format, got)
		}
	}
}

func TestPostgresConfigRejectsUnsupportedURL(t *testing.T) {
	for _, value := range []string{"", "sqlite://file.db", "postgres:///missing-host", "postgres://host/"} {
		if _, err := postgresConfig(value, time.Second); !errors.Is(err, ErrInvalidDatabaseURL) {
			t.Errorf("postgresConfig(%q) error = %v, want ErrInvalidDatabaseURL", value, err)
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

func TestRuntimeCloseDoesNotSkipStorageCleanupWhenContextCanceled(t *testing.T) {
	backend := &closeTrackingStorage{Storage: memory.New(slog.Default())}
	storage := &Storage{store: backend, logger: slog.Default()}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (&Runtime{storage: storage}).Close(ctx); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !backend.closed {
		t.Fatal("canceled context skipped upstream storage cleanup")
	}
	if _, err := storage.storeBackend(); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("storeBackend() error = %v, want ErrStorageUnavailable", err)
	}
}

func TestStorageStoreBackendRequiresStart(t *testing.T) {
	storage := &Storage{}
	if _, err := storage.storeBackend(); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("storeBackend() error = %v, want ErrStorageUnavailable", err)
	}
}

func TestStorageStartCancellationWaitsForUpstreamOpen(t *testing.T) {
	openStarted := make(chan struct{})
	releaseOpen := make(chan struct{})
	backend := &closeTrackingStorage{Storage: memory.New(slog.Default())}
	storage, err := NewStorage("postgres://example.test/izena", time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}
	storage.open = func(*dexsql.Postgres, *slog.Logger) (dexstorage.Storage, error) {
		close(openStarted)
		<-releaseOpen
		return backend, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() { startDone <- storage.start(ctx) }()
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
	if _, err := storage.storeBackend(); !errors.Is(err, ErrStorageUnavailable) {
		t.Fatalf("storeBackend() error = %v, want ErrStorageUnavailable", err)
	}
}
