//go:build integration

package db_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
)

func TestSessionsRespectUserStatusAndRevocationAcrossReactivation(t *testing.T) {
	ctx := context.Background()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	p, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close(ctx) })
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("migrations.Run() error = %v", err)
	}

	userID := uuid.New()
	now := time.Now().UTC()
	if _, err := p.CreateUser(ctx, db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local", ID: userID, Email: userID.String() + "@example.test", NormalizedEmail: userID.String() + "@example.test", DisplayName: "Integration user", Status: "active"}); err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	t.Cleanup(func() { _ = p.DeleteUser(ctx, userID) })

	plainToken := []byte("integration-session-token")
	hash := sha256.Sum256(plainToken)
	flowHash := sha256.Sum256([]byte(uuid.NewString()))
	generation, err := p.EnsureBrowserFlow(ctx, flowHash[:], now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CreateSessionForBrowserFlow(ctx, db.SessionRecord{
		TokenHash: hash[:], UserID: userID, CSRFSecret: []byte("integration-csrf-secret"),
		ExpiresAt:       now.Add(2 * time.Hour),
		BrowserFlowHash: flowHash[:],
	}, generation); err != nil {
		t.Fatalf("CreateSessionForBrowserFlow() error = %v", err)
	}
	if record, user, err := p.SessionByTokenHash(ctx, hash[:]); err != nil || !bytes.Equal(record.BrowserFlowHash, flowHash[:]) || user.ID != userID || user.DisplayName != "Integration user" {
		t.Fatalf("SessionByTokenHash(active) user = %s, error = %v; want stored binding and user", user.ID, err)
	}

	if _, err := p.SetUserStatus(ctx, userID, "disabled", &now); err != nil {
		t.Fatalf("SetUserStatus(disabled) error = %v", err)
	}
	if _, _, err := p.SessionByTokenHash(ctx, hash[:]); err != db.ErrSessionNotFound {
		t.Fatalf("SessionByTokenHash(disabled) error = %v, want db.ErrSessionNotFound", err)
	}
	if _, err := p.SetUserStatus(ctx, userID, "active", nil); err != nil {
		t.Fatalf("SetUserStatus(active) error = %v", err)
	}
	if _, _, err := p.SessionByTokenHash(ctx, hash[:]); err != nil {
		t.Fatalf("SessionByTokenHash(reactivated) error = %v; stale sessions must be explicitly revoked", err)
	}
	if err := p.DeleteUserSessions(ctx, userID); err != nil {
		t.Fatalf("DeleteUserSessions() error = %v", err)
	}
	if _, _, err := p.SessionByTokenHash(ctx, hash[:]); err != db.ErrSessionNotFound {
		t.Fatalf("SessionByTokenHash(revoked) error = %v, want db.ErrSessionNotFound", err)
	}
	t.Run("logout removes the binding and fences pending callbacks", func(t *testing.T) {
		flow := sha256.Sum256([]byte(uuid.NewString()))
		revision, err := p.EnsureBrowserFlow(ctx, flow[:], now)
		if err != nil {
			t.Fatal(err)
		}
		bindingHash := sha256.Sum256([]byte(uuid.NewString()))
		binding := db.SessionRecord{
			TokenHash: bindingHash[:], UserID: userID, BrowserFlowHash: flow[:],
			CSRFSecret: []byte("request-only-placeholder"), ExpiresAt: now.Add(time.Hour),
		}
		if err := p.CreateSessionForBrowserFlow(ctx, binding, revision); err != nil {
			t.Fatal(err)
		}
		if err := p.LogoutBrowserFlow(ctx, flow[:], now); err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.SessionByTokenHash(ctx, bindingHash[:]); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatalf("binding survived logout: %v", err)
		}
		if err := p.CreateSessionForBrowserFlow(ctx, binding, revision); !errors.Is(err, db.ErrBrowserFlowChanged) {
			t.Fatalf("old callback after logout = %v; want browser-flow conflict", err)
		}
	})

	t.Run("cleanup preserves active sessions", func(t *testing.T) {
		expired := db.SessionRecord{UserID: userID, ExpiresAt: now.Add(-time.Hour), BrowserFlowHash: flowHash[:]}
		var lockedHash []byte
		for index := range 2 {
			value := sha256.Sum256([]byte(uuid.NewString()))
			expired.TokenHash, expired.CSRFSecret = value[:], []byte("request-only-placeholder")
			if err := p.CreateSessionForBrowserFlow(ctx, expired, generation); err != nil {
				t.Fatal(err)
			}
			if index == 0 {
				lockedHash = expired.TokenHash
			}
		}
		activeHash := sha256.Sum256([]byte(uuid.NewString()))
		active := expired
		active.TokenHash, active.ExpiresAt = activeHash[:], now.Add(time.Hour)
		if err := p.CreateSessionForBrowserFlow(ctx, active, generation); err != nil {
			t.Fatal(err)
		}
		if location.Engine == connection.PostgreSQL {
			sqlDB := p.SQLDB(t)
			lock, err := sqlDB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback() }()
			if _, err := lock.ExecContext(ctx, "select token_hash from izena.sessions where token_hash = $1 for update", lockedHash); err != nil {
				t.Fatal(err)
			}
			bounded, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			count, err := p.DeleteExpiredSessions(bounded, now, 2)
			if err != nil || count != 1 {
				t.Fatalf("cleanup with a locked expired row = %d, %v; want one unlocked row without waiting", count, err)
			}
			if err := lock.Commit(); err != nil {
				t.Fatal(err)
			}
			if count, err := p.DeleteExpiredSessions(ctx, now, 2); err != nil || count != 1 {
				t.Fatalf("released expired binding was not collected: %d, %v", count, err)
			}
		} else {
			for range 2 {
				if count, err := p.DeleteExpiredSessions(ctx, now, 1); err != nil || count != 1 {
					t.Fatalf("bounded expired session cleanup = %d, %v; want one row", count, err)
				}
			}
		}
		if _, _, err := p.SessionByTokenHash(ctx, activeHash[:]); err != nil {
			t.Fatal("active session was removed")
		}
		if _, err := p.DeleteExpiredSessions(ctx, now, 257); !errors.Is(err, db.ErrInvalidCleanup) {
			t.Fatal("unbounded cleanup batch accepted")
		}
	})
	t.Run("login state cleanup is bounded and safe across replicas", func(t *testing.T) {
		var activeHash []byte
		for index := range 4 {
			hash := sha256.Sum256([]byte(uuid.NewString()))
			expiresAt := now.Add(-time.Hour)
			if index == 3 {
				expiresAt, activeHash = now.Add(time.Hour), hash[:]
			}
			if err := p.CreateLoginState(ctx, db.LoginStateRecord{StateHash: hash[:], BindingHash: hash[:], BrowserFlowHash: hash[:], Nonce: []byte("request-only-placeholder"), PKCEVerifierCiphertext: []byte("request-only-placeholder"), PKCEVerifierNonce: []byte("request-only-placeholder"), ReturnPath: "/", ExpiresAt: expiresAt}); err != nil {
				t.Fatal(err)
			}
		}
		if count, err := p.DeleteExpiredLoginStates(ctx, now, 1); err != nil || count != 1 {
			t.Fatalf("bounded login cleanup = %d, %v", count, err)
		}
		counts, failures := make(chan int64, 2), make(chan error, 2)
		var group sync.WaitGroup
		for range 2 {
			group.Go(func() {
				count, err := p.DeleteExpiredLoginStates(ctx, now, 1)
				counts <- count
				failures <- err
			})
		}
		group.Wait()
		if first, second := <-counts, <-counts; first+second != 2 {
			t.Fatalf("concurrent cleanup removed %d rows, want two distinct expired states", first+second)
		}
		for range 2 {
			if err := <-failures; err != nil {
				t.Fatal(err)
			}
		}
		if count, err := p.DeleteExpiredLoginStates(ctx, now, 256); err != nil || count != 0 {
			t.Fatalf("cleanup is not idempotent or deleted active state: %d, %v", count, err)
		}
		wrongProof := sha256.Sum256([]byte(uuid.NewString()))
		if _, err := p.ConsumeLoginState(ctx, activeHash, wrongProof[:], activeHash, now); !errors.Is(err, db.ErrLoginStateNotFound) {
			t.Fatalf("state consumed with wrong browser binding: %v", err)
		}
		if _, err := p.ConsumeLoginState(ctx, activeHash, activeHash, wrongProof[:], now); !errors.Is(err, db.ErrLoginStateNotFound) {
			t.Fatalf("state consumed with wrong browser flow: %v", err)
		}
		if _, err := p.ConsumeLoginState(ctx, activeHash, activeHash, activeHash, now); err != nil {
			t.Fatal("cleanup deleted an active login state")
		}
		if _, err := p.ConsumeLoginState(ctx, activeHash, activeHash, activeHash, now); !errors.Is(err, db.ErrLoginStateNotFound) {
			t.Fatalf("replayed login state was accepted: %v", err)
		}
		if _, err := p.DeleteExpiredLoginStates(ctx, now, 0); !errors.Is(err, db.ErrInvalidCleanup) {
			t.Fatal("invalid login cleanup batch accepted")
		}
	})
	t.Run("password requirement updates retain not-found semantics", func(t *testing.T) {
		for _, required := range []bool{true, false} {
			if err := p.SetUserMustChangePassword(ctx, userID, required); err != nil {
				t.Fatal(err)
			}
			user, err := p.UserByID(ctx, userID)
			if err != nil || user.MustChangePassword != required {
				t.Fatalf("stored password requirement = %t, %v; want %t", user.MustChangePassword, err, required)
			}
		}
		if err := p.SetUserMustChangePassword(ctx, uuid.New(), true); !errors.Is(err, db.ErrUserNotFound) {
			t.Fatalf("missing user update = %v; want ErrUserNotFound", err)
		}
	})
}
