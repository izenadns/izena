package dex

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"time"

	"github.com/dexidp/dex/server/connectors"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
)

// CurrentSession verifies the native proof before asking the application to
// check the binding. Only a verified activity report can renew the idle time.
func (i *Runtime) CurrentSession(ctx context.Context, proof string, bind func(session.AuthoritySession) (bool, error)) (session.AuthoritySession, error) {
	r := i.currentIssuer()
	if r == nil {
		return session.AuthoritySession{}, session.ErrOIDCProvider
	}
	manager := r.sessions
	cookie := &http.Cookie{Name: manager.Config.CookieName, Value: proof} //nolint:gosec // Incoming cookie for Dex's validator.
	if proof == "" || len(proof) > 16<<10 || cookie.Valid() != nil {
		return session.AuthoritySession{}, session.ErrSessionExpired
	}
	req := (&http.Request{Header: make(http.Header)}).WithContext(ctx)
	req.AddCookie(cookie)
	store := &sessionValidationStorage{Storage: manager.Storage, reads: r.sessionReads}
	manager.Storage = store
	native := manager.ValidSession(ctx, httptest.NewRecorder(), req)
	if ctx.Err() != nil || (store.err != nil && !errors.Is(store.err, dexstorage.ErrNotFound)) {
		return session.AuthoritySession{}, session.ErrOIDCProvider
	}
	if native == nil || !r.usableSession(*native, manager.Now()) {
		return session.AuthoritySession{}, session.ErrSessionExpired
	}
	if bind != nil {
		activity, err := bind(r.authoritySession(*native))
		if err != nil {
			return session.AuthoritySession{}, err
		}
		if activity {
			if err := r.renewSession(ctx, native); err != nil {
				return session.AuthoritySession{}, err
			}
		}
		if ctx.Err() != nil {
			return session.AuthoritySession{}, session.ErrOIDCProvider
		}
		if !r.usableSession(*native, manager.Now()) {
			return session.AuthoritySession{}, session.ErrSessionExpired
		}
	}
	return r.authoritySession(*native), nil
}

func (r *runningIssuer) authoritySession(native dexstorage.AuthSession) session.AuthoritySession {
	return session.AuthoritySession{
		ID: native.ID, Issuer: r.sessions.IssuerURL.String(), Provider: native.ConnectorID, AccountID: native.UserID,
		IdleExpiresAt: native.IdleExpiry, AbsoluteExpiresAt: native.AbsoluteExpiry,
	}
}

func (r *runningIssuer) usableSession(native dexstorage.AuthSession, now time.Time) bool {
	return slices.Contains(r.providers, native.ConnectorID) && native.ClientStates[clientID] != nil && r.authoritySession(native).ValidAt(now)
}

func (r *runningIssuer) renewSession(ctx context.Context, native *dexstorage.AuthSession) error {
	// Dex reads the current row in its own transaction. Check the original
	// proof and both deadlines again after waiting for other writers.
	renew := func(current dexstorage.AuthSession) (dexstorage.AuthSession, error) {
		if err := ctx.Err(); err != nil {
			return current, err
		}
		now := r.sessions.Now()
		if !r.usableSession(current, now) || current.ID != native.ID || current.UserID != native.UserID ||
			current.ConnectorID != native.ConnectorID ||
			subtle.ConstantTimeCompare([]byte(current.Secret), []byte(native.Secret)) != 1 {
			return current, session.ErrSessionExpired
		}
		if now.After(current.LastActivity) {
			current.LastActivity = now
			current.IdleExpiry = r.sessions.IdleExpiry(now)
			current.ClientStates[clientID].LastActivity = now
		}
		*native = current
		return current, nil
	}
	err := r.application.LockSessionActivity(ctx, native.ID, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return r.sessions.Storage.UpdateAuthSession(ctx, native.ID, renew)
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, dexstorage.ErrNotFound), errors.Is(err, db.ErrSessionNotFound), errors.Is(err, session.ErrSessionExpired):
		return session.ErrSessionExpired
	default:
		return session.ErrActivityUnavailable
	}
}

// Preserve Dex lookup failures and leave expired rows to its garbage collector.
// A stale validation snapshot must never delete recently refreshed sessions.
type sessionValidationStorage struct {
	dexstorage.Storage
	reads chan struct{}
	err   error
}

func (s *sessionValidationStorage) GetAuthSession(ctx context.Context, id string) (dexstorage.AuthSession, error) {
	// Dex SQL uses QueryRow without a context. Release a canceled caller
	// while keeping the read slot occupied until the driver returns.
	select {
	case s.reads <- struct{}{}:
	case <-ctx.Done():
		s.err = ctx.Err()
		return dexstorage.AuthSession{}, s.err
	}
	type result struct {
		native dexstorage.AuthSession
		err    error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-s.reads }()
		if ctx.Err() != nil {
			return
		}
		native, err := s.Storage.GetAuthSession(ctx, id)
		done <- result{native, err}
	}()
	select {
	case value := <-done:
		s.err = value.err
		return value.native, value.err
	case <-ctx.Done():
		s.err = ctx.Err()
		return dexstorage.AuthSession{}, s.err
	}
}

func (*sessionValidationStorage) DeleteAuthSession(context.Context, string) error { return nil }

func (i *Runtime) RevokeBrowserSession(ctx context.Context, sessionID string) error {
	r := i.currentIssuer()
	if r == nil {
		return session.ErrOIDCProvider
	}
	return deleteNativeSession(ctx, r.store, sessionID)
}

// RevokeIdentitySessions covers every native session for the verified provider
// account, including sessions which never completed a Izena callback.
func (r *Runtime) RevokeIdentitySessions(ctx context.Context, user db.UserRecord) error {
	local := user.IdentityProvider == connectors.LocalConnector
	if !local && len(user.UpstreamKey) != sha256.Size {
		if user.UpstreamKey == nil {
			return nil
		}
		return identity.ErrInvalidIdentity
	}
	current := r.currentIssuer()
	if current == nil {
		return session.ErrOIDCProvider
	}
	localID := user.ID.String()
	return revokeMatchingSessions(ctx, current.store, func(connectorID, upstreamID string) bool {
		if local {
			return connectorID == connectors.LocalConnector && upstreamID == localID
		}
		return claims.UpstreamKey(r.issuerURL, connectorID, upstreamID) == [sha256.Size]byte(user.UpstreamKey)
	})
}

func revokeMatchingSessions(ctx context.Context, store dexstorage.Storage, matches func(string, string) bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	sessions, err := store.ListAuthSessions(ctx)
	if err != nil {
		return session.ErrOIDCProvider
	}
	for _, native := range sessions {
		if matches(native.ConnectorID, native.UserID) {
			if err := deleteNativeSession(ctx, store, native.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func deleteNativeSession(ctx context.Context, store dexstorage.Storage, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := store.DeleteAuthSession(ctx, id); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
		return session.ErrOIDCProvider
	}
	return nil
}
