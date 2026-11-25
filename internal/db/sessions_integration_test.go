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

	nativeID := uuid.NewString()
	flowHash := sha256.Sum256([]byte(uuid.NewString()))
	csrf := sha256.Sum256([]byte(uuid.NewString()))
	record := db.SessionRecord{
		DexSessionID: nativeID, UserID: userID, CSRFSecret: csrf[:],
		ExpiresAt:       now.Add(2 * time.Hour),
		BrowserFlowHash: flowHash[:],
	}
	if err := p.CreateSession(ctx, record); err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}
	record.CSRFSecret = make([]byte, 32)
	if err := p.CreateSession(ctx, record); err != nil {
		t.Fatalf("bind same native session again: %v", err)
	}
	if binding, user, err := p.SessionBinding(ctx, "", flowHash[:]); err != nil || binding.DexSessionID != nativeID || !bytes.Equal(binding.CSRFSecret, csrf[:]) || user.ID != userID || user.DisplayName != "Integration user" {
		t.Fatalf("repeated callback changed the existing binding: %v", err)
	}
	record.DexSessionID = uuid.NewString()
	if err := p.CreateSession(ctx, record); err != nil {
		t.Fatalf("bind a new native session for the browser: %v", err)
	}
	if _, _, err := p.SessionBinding(ctx, nativeID, nil); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("older login binding survived the next completed sign-in: %v", err)
	}
	nativeID = record.DexSessionID

	if _, err := p.SetUserStatus(ctx, userID, "disabled", &now); err != nil {
		t.Fatalf("SetUserStatus(disabled) error = %v", err)
	}
	if _, _, err := p.SessionBinding(ctx, nativeID, nil); err != db.ErrSessionNotFound {
		t.Fatalf("lookup for disabled user error = %v, want db.ErrSessionNotFound", err)
	}
	if _, err := p.SetUserStatus(ctx, userID, "active", nil); err != nil {
		t.Fatalf("SetUserStatus(active) error = %v", err)
	}
	if _, _, err := p.SessionBinding(ctx, nativeID, nil); err != nil {
		t.Fatalf("lookup for reactivated user error = %v; stale sessions must be explicitly revoked", err)
	}
	if err := p.DeleteUserSessions(ctx, userID); err != nil {
		t.Fatalf("DeleteUserSessions() error = %v", err)
	}
	if _, _, err := p.SessionBinding(ctx, nativeID, nil); err != db.ErrSessionNotFound {
		t.Fatalf("lookup for revoked session error = %v, want db.ErrSessionNotFound", err)
	}
	t.Run("logout removes the binding and fences pending callbacks", func(t *testing.T) {
		flow := sha256.Sum256([]byte(uuid.NewString()))
		id := uuid.NewString()
		binding := db.SessionRecord{
			DexSessionID: id, UserID: userID, BrowserFlowHash: flow[:],
			CSRFSecret: []byte("request-only-placeholder"), ExpiresAt: now.Add(time.Hour),
		}
		if err := p.CreateSession(ctx, binding); err != nil {
			t.Fatal(err)
		}
		stateHash := sha256.Sum256([]byte(uuid.NewString()))
		if err := p.CreateLoginState(ctx, db.LoginStateRecord{
			StateHash: stateHash[:], BrowserFlowHash: flow[:], ReturnPath: "/", ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
		if err := p.LogoutBrowserFlow(ctx, flow[:]); err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.SessionBinding(ctx, id, nil); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatalf("binding survived logout: %v", err)
		}
		if _, err := p.ConsumeLoginState(ctx, stateHash[:], flow[:], now); !errors.Is(err, db.ErrLoginStateNotFound) {
			t.Fatalf("old callback after logout = %v; want missing login state", err)
		}
	})

	t.Run("cleanup preserves active sessions", func(t *testing.T) {
		expired := db.SessionRecord{UserID: userID, ExpiresAt: now.Add(-time.Hour)}
		var expiredIDs [2]string
		for index := range expiredIDs {
			hash := sha256.Sum256([]byte(uuid.NewString()))
			expired.DexSessionID, expired.CSRFSecret = uuid.NewString(), []byte("request-only-placeholder")
			expired.BrowserFlowHash = hash[:]
			if err := p.CreateSession(ctx, expired); err != nil {
				t.Fatal(err)
			}
			expiredIDs[index] = expired.DexSessionID
		}
		active := expired
		active.DexSessionID, active.ExpiresAt = uuid.NewString(), now.Add(time.Hour)
		active.BrowserFlowHash = flowHash[:]
		if err := p.CreateSession(ctx, active); err != nil {
			t.Fatal(err)
		}
		if location.Engine == connection.PostgreSQL {
			sqlDB := p.SQLDB(t)
			lock, err := sqlDB.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback() }()
			if _, err := lock.ExecContext(ctx, "select dex_session_id from izena.sessions where dex_session_id = $1 for update", expiredIDs[0]); err != nil {
				t.Fatal(err)
			}
			bounded, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if err := p.CleanupAuthenticationMetadata(bounded, now); err != nil {
				t.Fatal("cleanup waited for a locked binding", err)
			}
			if _, _, err := p.SessionBinding(ctx, expiredIDs[1], nil); !errors.Is(err, db.ErrSessionNotFound) {
				t.Fatal("cleanup skipped an unlocked binding", err)
			}
			if err := lock.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.CleanupAuthenticationMetadata(ctx, now); err != nil {
			t.Fatal(err)
		}
		for _, id := range expiredIDs {
			if _, _, err := p.SessionBinding(ctx, id, nil); !errors.Is(err, db.ErrSessionNotFound) {
				t.Fatal("expired binding survived cleanup", err)
			}
		}
		if _, _, err := p.SessionBinding(ctx, active.DexSessionID, nil); err != nil {
			t.Fatal("active session was removed")
		}
	})
	t.Run("login state cleanup is bounded and safe across replicas", func(t *testing.T) {
		active := sha256.Sum256([]byte(uuid.NewString()))
		flow := sha256.Sum256([]byte(uuid.NewString()))
		for range 257 {
			hash := sha256.Sum256([]byte(uuid.NewString()))
			if err := p.CreateLoginState(ctx, db.LoginStateRecord{StateHash: hash[:], BrowserFlowHash: flow[:], ReturnPath: "/", ExpiresAt: time.Unix(1, 0)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.CreateLoginState(ctx, db.LoginStateRecord{StateHash: active[:], BrowserFlowHash: active[:], ReturnPath: "/", ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		assertRemaining := func(want int) {
			t.Helper()
			var count int
			if err := p.SQLDB(t).QueryRowContext(ctx, "select count(*) from login_states where browser_flow_hash = $1", flow[:]).Scan(&count); err != nil || count != want {
				t.Fatalf("remaining expired login states = %d, %v; want %d", count, err, want)
			}
		}
		if err := p.CleanupAuthenticationMetadata(ctx, now); err != nil {
			t.Fatal(err)
		}
		assertRemaining(1)
		failures := make(chan error, 2)
		var group sync.WaitGroup
		for range 2 {
			group.Go(func() {
				failures <- p.CleanupAuthenticationMetadata(ctx, now)
			})
		}
		group.Wait()
		for range 2 {
			if err := <-failures; err != nil {
				t.Fatal(err)
			}
		}
		assertRemaining(0)
		wrongProof := sha256.Sum256([]byte(uuid.NewString()))
		if _, err := p.ConsumeLoginState(ctx, active[:], wrongProof[:], now); !errors.Is(err, db.ErrLoginStateNotFound) {
			t.Fatalf("state consumed with wrong browser flow: %v", err)
		}
		if _, err := p.ConsumeLoginState(ctx, active[:], active[:], now); err != nil {
			t.Fatal("cleanup deleted an active login state")
		}
		if _, err := p.ConsumeLoginState(ctx, active[:], active[:], now); !errors.Is(err, db.ErrLoginStateNotFound) {
			t.Fatalf("replayed login state was accepted: %v", err)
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
