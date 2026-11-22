package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNewPoolAppliesDatabaseSettings(t *testing.T) {
	p, err := NewPool("postgres://izena@localhost/izena?sslmode=disable&standard_conforming_strings=off&default_query_exec_mode=simple_protocol", config.DatabaseConfig{
		MaxConns:        12,
		MinConns:        3,
		ConnMaxLifetime: 4 * time.Minute,
		ConnMaxIdleTime: 2 * time.Minute,
		StartupTimeout:  30 * time.Second,
		QueryTimeout:    7 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	poolConfig := p.config
	if poolConfig.ConnConfig.RuntimeParams["standard_conforming_strings"] != "on" {
		t.Fatal("PostgreSQL connection did not require standard-conforming strings")
	}
	if poolConfig.ConnConfig.DefaultQueryExecMode != pgx.QueryExecModeExec {
		t.Fatal("PostgreSQL connection did not replace simple protocol with server-side binding")
	}
	if poolConfig.MaxConns != 12 || poolConfig.MinConns != 3 {
		t.Fatalf("pool limits = (%d, %d), want (12, 3)", poolConfig.MaxConns, poolConfig.MinConns)
	}
	if poolConfig.MaxConnLifetime != 4*time.Minute || poolConfig.MaxConnIdleTime != 2*time.Minute {
		t.Fatalf("pool lifetimes = (%s, %s)", poolConfig.MaxConnLifetime, poolConfig.MaxConnIdleTime)
	}
}

func TestNewPoolRedactsInvalidDatabaseURL(t *testing.T) {
	canaryBytes := make([]byte, 16)
	if _, err := rand.Read(canaryBytes); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	canary := hex.EncodeToString(canaryBytes)
	_, err := NewPool("postgres://izena:"+canary, config.DatabaseConfig{})
	if !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("NewPool() error = %v, want ErrInvalidURL", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("error exposed database credentials: %v", err)
	}
}

func TestNewPoolRejectsInvalidSettings(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.DatabaseConfig
	}{
		{name: "zero maximum", cfg: config.DatabaseConfig{MaxConns: 0}},
		{name: "minimum exceeds maximum", cfg: config.DatabaseConfig{MaxConns: 1, MinConns: 2}},
		{name: "maximum overflows int32", cfg: config.DatabaseConfig{MaxConns: 1 << 31}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewPool("postgres://izena@localhost/izena?sslmode=disable", test.cfg)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewPool() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestDatabaseErrorDoesNotExposeDependencyCause(t *testing.T) {
	dependencyError := &pgconn.ConnectError{}
	err := NewError("start", ErrStartup, dependencyError)
	var server *pgconn.ConnectError
	if errors.As(err, &server) {
		t.Fatal("database error exposed the dependency connection error")
	}
	for _, code := range []string{"23505", "23503"} {
		err := queryError("query row", &pgconn.PgError{Code: code})
		if got, want := errors.Is(err, ErrUnique), code == "23505"; got != want {
			t.Fatalf("unique constraint classification for %s = %t, want %t", code, got, want)
		}
		var postgresError *pgconn.PgError
		if errors.As(err, &postgresError) {
			t.Fatal("database error exposed the dependency query error")
		}
	}
}

func TestQueryContextUsesShortestDeadline(t *testing.T) {
	p := &Pool{queryTimeout: 20 * time.Millisecond}

	ctx, cancel := p.QueryContext(context.Background())
	defer cancel()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("QueryContext() did not add a default deadline")
	}

	caller, callerCancel := context.WithTimeout(context.Background(), time.Second)
	defer callerCancel()
	withCallerDeadline, cancel := p.QueryContext(caller)
	defer cancel()
	if withCallerDeadline == caller {
		t.Fatal("QueryContext() did not apply the shorter default deadline")
	}
	deadline, _ := withCallerDeadline.Deadline()
	if remaining := time.Until(deadline); remaining <= 0 || remaining > 100*time.Millisecond {
		t.Fatalf("default deadline has %s remaining, want approximately 20ms", remaining)
	}

	shortCaller, shortCancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer shortCancel()
	withShortCaller, cancel := p.QueryContext(shortCaller)
	defer cancel()
	if withShortCaller != shortCaller {
		t.Fatal("QueryContext() replaced the caller's earlier deadline")
	}
}

func TestStartUnavailableDatabaseRespectsStartupBudget(t *testing.T) {
	p, err := NewPool("postgres://izena@127.0.0.1:1/izena?connect_timeout=1", config.DatabaseConfig{
		MaxConns:        1,
		ConnMaxLifetime: time.Minute,
		ConnMaxIdleTime: time.Minute,
		StartupTimeout:  120 * time.Millisecond,
		QueryTimeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	started := time.Now()
	err = p.Start(context.Background())
	if !errors.Is(err, ErrStartup) {
		t.Fatalf("Start() error = %v, want ErrStartup", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("startup took %s, want it bounded by the configured budget", elapsed)
	}
}

func TestStartCancellationInterruptsRetry(t *testing.T) {
	p, err := NewPool("postgres://izena@127.0.0.1:1/izena?connect_timeout=1", config.DatabaseConfig{
		MaxConns:        1,
		ConnMaxLifetime: time.Minute,
		ConnMaxIdleTime: time.Minute,
		StartupTimeout:  time.Minute,
		QueryTimeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	startDone := make(chan error, 1)
	go func() { startDone <- p.Start(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-startDone:
		if !errors.Is(err, ErrStartup) && !errors.Is(err, context.Canceled) {
			t.Fatalf("Start() error = %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Start() did not stop after cancellation")
	}
}
