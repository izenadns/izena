//go:build integration

package db_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"

	"github.com/google/uuid"
)

func createSessionUser(t *testing.T, p *db.Pool, id uuid.UUID) db.UserRecord {
	t.Helper()
	email := id.String() + "@example.test"
	user := db.UserRecord{ID: id, Email: email, NormalizedEmail: email, DisplayName: "Local operator", Status: "active", IdentityProvider: "local"}
	if _, err := p.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.DeleteUser(context.WithoutCancel(t.Context()), id); err != nil && !errors.Is(err, db.ErrUserNotFound) {
			t.Error(err)
		}
	})
	return user
}

func bindTestSession(t *testing.T, p *db.Pool, userID uuid.UUID, expiresAt time.Time) db.SessionRecord {
	t.Helper()
	record := db.SessionRecord{
		UserID: userID, DexSessionID: uuid.NewString(),
		CSRFSecret: randomHash(), BrowserFlowHash: randomHash(), ExpiresAt: expiresAt,
	}
	if err := p.CreateSession(t.Context(), record); err != nil {
		t.Fatal(err)
	}
	return record
}

func randomHash() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func TestBrowserStateAndBinding(t *testing.T) {
	ctx := t.Context()
	p, other := replicaPools(t)
	live := time.Now().Add(time.Hour)
	flow := randomHash()
	state := db.LoginStateRecord{StateHash: randomHash(), ReturnPath: "/identities?tab=groups", BrowserFlowHash: flow, ExpiresAt: live}
	if err := p.CreateLoginState(ctx, state); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ConsumeLoginState(ctx, state.StateHash, randomHash(), time.Now()); !errors.Is(err, db.ErrLoginStateNotFound) {
		t.Fatalf("wrong flow: %v", err)
	}
	results := make(chan error, 2)
	for _, pool := range []*db.Pool{p, other} {
		go func() {
			path, err := pool.ConsumeLoginState(ctx, state.StateHash, flow, time.Now())
			if err == nil && path != state.ReturnPath {
				err = errors.New("consuming state lost the return path")
			}
			results <- err
		}()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, db.ErrLoginStateNotFound) {
		t.Fatalf("expected a single successful callback, got %v and %v", a, b)
	}
	s := db.SessionRecord{UserID: uuid.New(), DexSessionID: uuid.NewString(), BrowserFlowHash: flow, CSRFSecret: randomHash(), ExpiresAt: live}
	user := createSessionUser(t, p, s.UserID)
	t.Run("reject malformed browser identity rows", func(t *testing.T) {
		bad := s
		bad.DexSessionID, bad.CSRFSecret = uuid.NewString(), []byte{1}
		if err := p.CreateSession(ctx, bad); err == nil {
			t.Fatal("stored a short CSRF secret")
		}
		state := db.LoginStateRecord{StateHash: []byte{1}, BrowserFlowHash: s.BrowserFlowHash, ReturnPath: "/", ExpiresAt: s.ExpiresAt}
		if err := p.CreateLoginState(ctx, state); err == nil {
			t.Fatal("stored a short state hash")
		}
		if _, err := p.SQLDB(t).ExecContext(ctx, "update users set normalized_email = '' where id = $1", s.UserID); err == nil {
			t.Fatal("stored an empty normalized email")
		}
	})
	if err := p.CreateSession(ctx, s); err != nil {
		t.Fatal(err)
	}
	repeat := s
	repeat.CSRFSecret = randomHash()
	if err := other.CreateSession(ctx, repeat); err != nil {
		t.Fatal(err)
	}
	checkOriginal := func(pool *db.Pool) {
		t.Helper()
		binding, owner, err := pool.SessionBinding(ctx, "", flow)
		if err != nil || binding.DexSessionID != s.DexSessionID || !bytes.Equal(binding.CSRFSecret, s.CSRFSecret) || owner.ID != user.ID || owner.DisplayName != user.DisplayName {
			t.Fatalf("original browser binding changed: %v", err)
		}
	}
	checkOriginal(p)
	repeat.DexSessionID = uuid.NewString()
	missingOwner := repeat
	missingOwner.UserID = uuid.New()
	if err := p.CreateSession(ctx, missingOwner); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("replaced a session with an unknown owner: %v", err)
	}
	checkOriginal(other)
	if err := other.CreateSession(ctx, repeat); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.SessionBinding(ctx, s.DexSessionID, nil); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatal("superseded session remains available", err)
	}
	now := time.Now()
	if _, err := p.SetUserStatus(ctx, user.ID, "disabled", &now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := other.SessionBinding(ctx, repeat.DexSessionID, flow); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatal("disabled user retained a usable session", err)
	}
	if _, err := p.SetUserStatus(ctx, user.ID, "active", nil); err != nil {
		t.Fatal(err)
	}
	binding, owner, err := p.SessionBinding(ctx, "", flow)
	if err != nil || binding.DexSessionID != repeat.DexSessionID || !bytes.Equal(binding.CSRFSecret, repeat.CSRFSecret) || owner.ID != user.ID {
		t.Fatal("browser flow did not resolve to the replacement session", err)
	}
	if err := other.CreateLoginState(ctx, state); err != nil {
		t.Fatal(err)
	}
	if _, engine := db.TestDatabase(t); engine == connection.PostgreSQL {
		barrier, err := p.BeginLocked(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = barrier.Rollback(ctx) }()
		if err := p.LogoutBrowserFlow(db.WithTransaction(ctx, barrier), flow); err != nil {
			t.Fatal(err)
		}
		renewed := make(chan error, 1)
		go func() {
			renewed <- other.LockSessionActivity(ctx, repeat.DexSessionID, func() error {
				return errors.New("renewed a binding removed during the wait")
			})
		}()
		if err := waitForBlockedPeer(ctx, barrier); err != nil {
			t.Fatal(err)
		}
		if err := barrier.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-renewed; !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatalf("activity queued before logout = %v", err)
		}
	} else if err := other.Lock(ctx, func(ctx context.Context) error { return other.LogoutBrowserFlow(ctx, flow) }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.SessionBinding(ctx, repeat.DexSessionID, flow); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("old session survived logout: %v", err)
	}
	if _, err := p.ConsumeLoginState(ctx, state.StateHash, flow, time.Now()); !errors.Is(err, db.ErrLoginStateNotFound) {
		t.Fatalf("pending login survived logout: %v", err)
	}
}

func TestSessionsBelongToUsers(t *testing.T) {
	ctx := t.Context()
	p := repository(t)
	owner := createSessionUser(t, p, uuid.New())
	peer := createSessionUser(t, p, uuid.New())
	live := time.Now().Add(time.Hour)
	first := bindTestSession(t, p, owner.ID, live)
	second := bindTestSession(t, p, peer.ID, live)
	if err := p.DeleteUserSessions(ctx, first.UserID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.SessionBinding(ctx, first.DexSessionID, nil); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatal("revoked session still available", err)
	}
	if _, remaining, err := p.SessionBinding(ctx, second.DexSessionID, nil); err != nil || remaining.ID != second.UserID {
		t.Fatal("revocation affected a different user", err)
	}
	if err := p.CreateSession(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteUser(ctx, first.UserID); err != nil {
		t.Fatal(err)
	}
	var exists bool
	err := p.QueryRow(ctx, "select exists(select 1 from sessions where dex_session_id = ?)", first.DexSessionID).Scan(&exists)
	if err != nil || exists {
		t.Fatal("orphaned session after deleting the first user", err)
	}
	_, remaining, err := p.SessionBinding(ctx, second.DexSessionID, nil)
	if err != nil || remaining.ID != second.UserID || remaining.Email != peer.Email {
		t.Fatal("second user's binding changed", err)
	}
}

func TestCleanupSharesTransactionAndExcludesOtherReplicas(t *testing.T) {
	ctx := t.Context()
	p, other := replicaPools(t)
	user := createSessionUser(t, p, uuid.New())
	flow := randomHash()
	const expired = 258 // One full batch, one locked row and one unlocked row.
	past, live := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for range expired {
		if err := p.CreateLoginState(ctx, db.LoginStateRecord{StateHash: randomHash(), BrowserFlowHash: flow, ReturnPath: "/", ExpiresAt: past}); err != nil {
			t.Fatal(err)
		}
	}
	pending := db.LoginStateRecord{StateHash: randomHash(), BrowserFlowHash: randomHash(), ReturnPath: "/identities?tab=groups", ExpiresAt: live}
	if err := p.CreateLoginState(ctx, pending); err != nil {
		t.Fatal(err)
	}
	expiredID := bindTestSession(t, p, user.ID, past).DexSessionID
	locked := bindTestSession(t, p, user.ID, past)
	liveID := bindTestSession(t, p, user.ID, live).DexSessionID
	for _, lookup := range []struct {
		id   string
		flow []byte
	}{{locked.DexSessionID, nil}, {"", locked.BrowserFlowHash}} {
		if _, _, err := p.SessionBinding(ctx, lookup.id, lookup.flow); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatalf("expired session found before cleanup: %v", err)
		}
	}
	if err := p.LockSessionActivity(ctx, locked.DexSessionID, func() error {
		return errors.New("renewed an expired binding")
	}); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("expired binding activity = %v", err)
	}
	assertRetained := func(wantExpired, wantLocked bool) {
		t.Helper()
		var active, old, held bool
		err := p.QueryRow(ctx, "select exists(select 1 from sessions where dex_session_id = ?), "+
			"exists(select 1 from sessions where dex_session_id = ?), exists(select 1 from sessions where dex_session_id = ?)",
			liveID, expiredID, locked.DexSessionID).Scan(&active, &old, &held)
		if err != nil || !active || old != wantExpired || held != wantLocked {
			t.Fatalf("retention: live=%v expired=%v locked=%v: %v", active, old, held, err)
		}
	}
	count := func(scope context.Context, want int) {
		t.Helper()
		var got int
		if err := p.QueryRow(scope, "select count(*) from login_states where browser_flow_hash = ?", flow).Scan(&got); err != nil || got != want {
			t.Fatalf("remaining expired login states = %d, %v, want %d", got, err, want)
		}
	}
	failed := errors.New("enqueue failed")
	if err := p.CleanupAuthenticationMetadata(ctx, func(context.Context) error { return failed }); !errors.Is(err, failed) {
		t.Fatalf("failed continuation: %v", err)
	}
	count(ctx, expired)
	assertRetained(true, true)
	var locker *db.Transaction
	var err error
	if _, engine := db.TestDatabase(t); engine == connection.PostgreSQL {
		// A callback and a renewal can each hold a row during cleanup.
		locker, err = p.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = locker.Rollback(ctx) }()
		if _, err := locker.Exec(ctx, "select state_hash from login_states where browser_flow_hash = ? limit 1 for update", flow); err != nil {
			t.Fatal(err)
		}
		if _, err := locker.Exec(ctx, "select dex_session_id from sessions where dex_session_id = ? for update", locked.DexSessionID); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	unexpected := func(context.Context) error { return errors.New("unexpected cleanup continuation") }
	err = p.CleanupAuthenticationMetadata(ctx, func(active context.Context) error {
		calls++
		count(active, 2)
		if locker == nil {
			return nil
		}
		count(ctx, expired)
		return other.CleanupAuthenticationMetadata(ctx, unexpected)
	})
	if err != nil || calls != 1 {
		t.Fatalf("cleanup: continuations=%d error=%v", calls, err)
	}
	count(ctx, 2)
	if locker != nil {
		assertRetained(false, true)
		if err := other.CleanupAuthenticationMetadata(ctx, unexpected); err != nil {
			t.Fatal(err)
		}
		count(ctx, 1)
		if err := locker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	failures := make(chan error, 2)
	var group sync.WaitGroup
	for _, pool := range []*db.Pool{p, other} {
		group.Go(func() {
			failures <- pool.CleanupAuthenticationMetadata(ctx, unexpected)
		})
	}
	group.Wait()
	for range 2 {
		if err := <-failures; err != nil {
			t.Fatal(err)
		}
	}
	count(ctx, 0)
	assertRetained(false, false)
	if path, err := p.ConsumeLoginState(ctx, pending.StateHash, pending.BrowserFlowHash, time.Now()); err != nil || path != pending.ReturnPath {
		t.Fatalf("cleanup changed a pending login: %q, %v", path, err)
	}
}
