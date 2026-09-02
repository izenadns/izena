//go:build integration

package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
)

func TestPoolAppliesDefaultQueryTimeout(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	for _, name := range []string{"pool", "transaction"} {
		t.Run(name, func(t *testing.T) {
			p, err := NewPool(databaseURL, config.DatabaseConfig{
				MaxConns:        1,
				MinConns:        1,
				ConnMaxLifetime: time.Minute,
				ConnMaxIdleTime: time.Minute,
				StartupTimeout:  10 * time.Second,
				QueryTimeout:    50 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("NewPool() error = %v", err)
			}
			if err := p.Start(context.Background()); err != nil {
				t.Fatalf("Start() error = %v", err)
			}
			t.Cleanup(func() { _ = p.Close(context.Background()) })

			exec := p.Exec
			if name == "transaction" {
				tx, err := p.Begin(context.Background())
				if err != nil {
					t.Fatalf("Begin() error = %v", err)
				}
				defer func() { _ = tx.Rollback(context.Background()) }()
				exec = tx.Exec
			}
			_, err = exec(context.Background(), "select pg_sleep(0.2)")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Exec() error = %v, want context deadline exceeded", err)
			}
		})
	}
}

func TestPoolQueryCancellationInterruptsLongQuery(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	p, err := NewPool(databaseURL, config.DatabaseConfig{
		MaxConns:        1,
		MinConns:        1,
		ConnMaxLifetime: time.Minute,
		ConnMaxIdleTime: time.Minute,
		StartupTimeout:  10 * time.Second,
		QueryTimeout:    time.Minute,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close(context.Background()) })

	ctx, cancel := context.WithCancel(context.Background())
	queryDone := make(chan error, 1)
	go func() {
		_, queryErr := p.Exec(ctx, "select pg_sleep(5)")
		queryDone <- queryErr
	}()
	time.Sleep(25 * time.Millisecond)
	cancel()
	select {
	case err := <-queryDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Exec() error = %v, want context canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Exec() did not stop after caller cancellation")
	}
}
