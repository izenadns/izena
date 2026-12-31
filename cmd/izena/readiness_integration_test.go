//go:build integration

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/jobs"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
)

func TestProductionReadinessTracksRequiredDatastores(t *testing.T) {
	ctx := t.Context()
	databaseURL, engine := db.TestDatabase(t)
	p := dbtest.Open(t, databaseURL, 4)
	directory, err := identity.NewDirectory(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := authz.NewRuntime(p, databaseURL, 20*time.Second, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = authorization.Close(ctx) }()
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := dex.NewRuntime(databaseURL, 20*time.Second, p, "https://app.example.test", key,
		config.IdentityProvidersConfig{}, config.SessionConfig{LoginStateTimeout: 10 * time.Minute, IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = issuer.Close(ctx) }()
	queue := jobs.New(p, nil, 0)
	defer func() { _ = queue.Close(ctx) }()
	readiness := observability.NewReadiness(queue.Ready, authorization.Ready, issuer.Ready)
	httpServer := newHTTPServer(&config.Config{}, ctx, httpDependencies{Readiness: readiness})
	assertProductionHealthStatus(t, httpServer, "/health/live", http.StatusOK)
	readiness.SetReady()
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	if err := issuer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	if err := authorization.Start(ctx); err != nil {
		t.Fatal(err)
	}

	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}

	readiness.SetNotReady()
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	readiness.SetReady()
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusOK)
	if engine == connection.PostgreSQL {
		tx, err := dbtest.OpenSQL(t, databaseURL).BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, "lock table public.keys in access exclusive mode"); err != nil {
			t.Fatal(err)
		}
		assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
		assertProductionHealthStatus(t, httpServer, "/health/live", http.StatusOK)
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusOK)
		// Native stores stay available when this replica stops consuming work.
		if err := queue.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	} else if err := issuer.Close(ctx); err != nil {
		t.Fatal(err)
	}
	assertProductionHealthStatus(t, httpServer, "/health/ready", http.StatusServiceUnavailable)
	assertProductionHealthStatus(t, httpServer, "/health/live", http.StatusOK)
}

func assertProductionHealthStatus(t *testing.T, server *http.Server, path string, want int) {
	t.Helper()
	recorder := httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	if recorder.Code != want {
		t.Fatalf("%s status = %d, want %d (%s)", path, recorder.Code, want, recorder.Body.String())
	}
}

func TestDatabaseStartupBoundsLockWait(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	peer := dbtest.Open(t, url, 2)
	p, err := db.NewPool(url, config.DatabaseConfig{
		MaxConns: 3, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 500 * time.Millisecond, QueryTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close(t.Context()) }()
	if err := p.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	d := migratedDatabase{Pool: p}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := peer.Lock(ctx, func(context.Context) error {
		if err := d.Start(ctx); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			t.Fatalf("startup did not respect configured timeout: %v, parent %v", err, ctx.Err())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
