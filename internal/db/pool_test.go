package db

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/izenadns/izena/internal/config"
)

func TestNewPoolAppliesDatabaseSettings(t *testing.T) {
	const dsn = "postgres://app@local@localhost/app?sslmode=disable&connect_timeout=1" +
		"&standard_conforming_strings=off&default_query_exec_mode=simple_protocol&application_name=a+b%20c"
	p, err := NewPool(dsn, config.DatabaseConfig{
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
	if poolConfig.ConnConfig.User != "app@local" || poolConfig.ConnConfig.Host != "localhost" {
		t.Fatal("PostgreSQL connection misparsed the username or host")
	}
	if poolConfig.ConnConfig.RuntimeParams["application_name"] != "a+b c" {
		t.Fatal("PostgreSQL connection changed literal plus signs or encoded spaces")
	}
	if got := poolConfig.ConnConfig.ConnectTimeout; got != time.Second {
		t.Fatalf("shorter PostgreSQL connect timeout replaced with %s", got)
	}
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
	canary := rand.Text()
	_, err := NewPool("postgres://app:"+canary, config.DatabaseConfig{})
	if !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("NewPool() error = %v, want ErrInvalidURL", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("error exposed database credentials: %v", err)
	}
}

func TestNewPoolRejectsInvalidSettings(t *testing.T) {
	for _, test := range []struct {
		name     string
		max, min int
	}{
		{"zero maximum", 0, 0},
		{"minimum exceeds maximum", 2, 3},
		{"maximum overflows int32", 1 << 31, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewPool("postgres://app@localhost/app?sslmode=disable", config.DatabaseConfig{
				MaxConns: test.max, MinConns: test.min, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
				StartupTimeout: time.Minute, QueryTimeout: time.Second,
			})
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
		cause := &pgconn.PgError{Code: code}
		if got, want := (postgresDriver{}).environmentDependency(cause), code == "23503"; got != want {
			t.Fatalf("environment dependency classification for %s = %t, want %t", code, got, want)
		}
		err := queryError("query row", cause)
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
	synctest.Test(t, func(t *testing.T) {
		p := &Pool{queryTimeout: 20 * time.Millisecond}
		caller, cancelCaller := context.WithTimeout(context.Background(), time.Second)
		defer cancelCaller()
		for _, parent := range []context.Context{context.Background(), caller} {
			want := time.Now().Add(p.queryTimeout)
			ctx, cancel := p.QueryContext(parent)
			deadline, ok := ctx.Deadline()
			cancel()
			if !ok || !deadline.Equal(want) {
				t.Fatalf("QueryContext(%v) deadline = %v, want %v", parent, deadline, want)
			}
		}

		short, cancelShort := context.WithTimeout(context.Background(), 5*time.Millisecond)
		defer cancelShort()
		ctx, cancel := p.QueryContext(short)
		cancel()
		if ctx != short || short.Err() != nil {
			t.Fatal("QueryContext() replaced or canceled the caller's earlier deadline")
		}
	})
}

func TestStartUnavailableDatabaseRespectsStartupBudget(t *testing.T) {
	p, err := NewPool("postgres://app@127.0.0.1:1/app?connect_timeout=1", config.DatabaseConfig{
		MaxConns:        1,
		ConnMaxLifetime: time.Minute,
		ConnMaxIdleTime: time.Minute,
		StartupTimeout:  120 * time.Millisecond,
		QueryTimeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if got := p.config.ConnConfig.ConnectTimeout; got != 120*time.Millisecond {
		t.Fatalf("connection timeout exceeds startup budget: %s", got)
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

func TestStartCancellationInterruptsHandshake(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	p, err := NewPool("postgres://app@"+listener.Addr().String()+"/app?sslmode=disable", config.DatabaseConfig{
		MinConns:        1,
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
	defer cancel()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cancel()
	select {
	case err := <-startDone:
		if !errors.Is(err, ErrStartup) && !errors.Is(err, context.Canceled) {
			t.Fatalf("Start() error = %v, want cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Start() did not stop after cancellation")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	cleanup, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if err := p.Close(cleanup); err != nil {
		t.Fatal(err)
	}
}
