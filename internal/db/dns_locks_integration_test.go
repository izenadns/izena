//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/locking"
)

func TestDNSTargetLocks(t *testing.T) {
	url, engine := db.TestDatabase(t)
	// Two connections leave one slot for local DNS writes.
	p := dbtest.Open(t, url, 2)
	first := registerForWork(t, p, "test", "one")
	other := registerForWork(t, p, "test", "two")
	alias := registerForWork(t, p, "test", "one")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nop := func(context.Context) error { return nil }
	err := p.LockDNS(ctx, first.ID, "red", func(context.Context) error {
		wait, stop := context.WithTimeout(ctx, 80*time.Millisecond)
		defer stop()
		return p.LockDNS(wait, other.ID, "red", nop)
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("local DNS write exceeded capacity: %v", err)
	}
	if engine == connection.SQLite {
		return
	}
	peer := dbtest.Open(t, url, 4)
	if err := p.LockDNS(ctx, first.ID, "red", func(held context.Context) error {
		if !locking.MutationLockHeld(held) {
			t.Fatal("no mutation slot reserved")
		}
		if err := p.LockDNS(held, first.ID, "red", nop); err != nil {
			t.Fatal(err)
		}
		if err := p.LockDNS(held, other.ID, "red", nop); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("switched targets: %v", err)
		}
		if err := peer.LockDNS(ctx, other.ID, "red", nop); err != nil {
			t.Fatalf("independent target blocked: %v", err)
		}
		if err := peer.LockDNS(ctx, alias.ID, "blue", nop); err != nil {
			t.Fatalf("independent zone on same store blocked: %v", err)
		}
		wait, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() {
			done <- peer.LockDNS(wait, alias.ID, "red", nop)
		}()
		select {
		case err := <-done:
			t.Fatalf("same target in another environment did not wait: %v", err)
		case <-time.After(120 * time.Millisecond):
		}
		stop()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled request waited for the zone lock: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := peer.LockDNS(ctx, alias.ID, "red", nop); err != nil {
		t.Fatalf("cancelled waiter or finished writer left a lock behind: %v", err)
	}
}
