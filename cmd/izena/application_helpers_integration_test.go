//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/jobs"
	"github.com/izenadns/izena/internal/secrets"
)

func testInstallationWorkKey(t *testing.T, databaseURL string, key []byte) {
	t.Helper()
	ctx := t.Context()
	master, err := secrets.NewMasterKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pool := dbtest.Open(t, databaseURL, 2)
	first, err := jobs.InstallationKey(ctx, pool, master)
	if err != nil {
		t.Fatal(err)
	}
	if first == master || first == (secrets.MasterKey{}) {
		t.Fatal("expected a separate work key")
	}
	if err := pool.Close(ctx); err != nil {
		t.Fatal(err)
	}

	pool = dbtest.Open(t, databaseURL, 2)
	other := make([]byte, secrets.MasterKeySize)
	rand.Read(other)
	wrong, err := secrets.NewMasterKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.InstallationKey(ctx, pool, wrong); !errors.Is(err, secrets.ErrInvalidKey) {
		t.Fatalf("different installation key: %v", err)
	}
	second, err := jobs.InstallationKey(ctx, pool, master)
	if err != nil {
		t.Fatal("original installation key rejected", err)
	}
	if first != second {
		t.Fatal("work key changed after reopening the database")
	}
}

func writeTestFile(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type testApplicationListener struct {
	*http.Server
	listener net.Listener
	started  chan struct{}
}

func (s testApplicationListener) ListenAndServe() error {
	close(s.started)
	return s.Serve(s.listener)
}

func startTestApplication(t *testing.T, address, publicURL string, loadConnectors connectorLoader) (string, func()) {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	origin := "http://" + listener.Addr().String()
	if publicURL == "" {
		publicURL = origin
	}
	t.Setenv(config.EnvPublicURL, publicURL)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv(replicaOrigin) != "" && cfg.DatabaseURL() != os.Getenv("IZENA_TEST_REPLICA_DATABASE_URL") {
		t.Fatal("invalid replica fixture")
	}
	ctx, cancel := context.WithCancel(t.Context())
	deps, err := newDependencies(cfg, ctx, nil, loadConnectors)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	buildServices := deps.BuildServices
	started := make(chan struct{})
	deps.BuildServices = func() (app.Services, error) {
		services, err := buildServices()
		if err == nil {
			server, ok := services.HTTP.(*http.Server)
			if !ok {
				return app.Services{}, errors.New("application did not create an HTTP server")
			}
			services.HTTP = testApplicationListener{Server: server, listener: listener, started: started}
		}
		return services, err
	}
	finished := make(chan struct{})
	var runErr error
	go func() {
		runErr = app.Run(ctx, *cfg, deps)
		close(finished)
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	readyContext, readyCancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer readyCancel()
	select {
	case <-started:
	case <-finished:
		t.Fatalf("application stopped during startup: %v", runErr)
	case <-readyContext.Done():
		t.Fatal("application did not start serving")
	}
	return origin, func() {
		t.Helper()
		cancel()
		<-finished
		if runErr != nil {
			t.Fatalf("application shutdown: %v", runErr)
		}
	}
}
