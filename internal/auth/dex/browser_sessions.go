package dex

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/http/httptest"
	"time"

	dexconnectors "github.com/dexidp/dex/server/connectors"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
)

func (r *Runtime) CurrentSession(ctx context.Context, proof string, bind func(string) (bool, error)) (session.AuthoritySession, error) {
	current := r.currentIssuer()
	if current == nil {
		return session.AuthoritySession{}, session.ErrOIDCProvider
	}
	manager := current.sessionManager
	if len(proof) > 16384 {
		return session.AuthoritySession{}, session.ErrSessionExpired
	}
	request := (&http.Request{Header: make(http.Header)}).WithContext(ctx)
	request.AddCookie(&http.Cookie{Name: manager.Config.CookieName, Value: proof}) //nolint:gosec // This models an incoming Cookie header.
	store := &sessionValidationStorage{Storage: manager.Storage}
	validator := *manager
	validator.Storage = store
	native := validator.ValidSession(ctx, httptest.NewRecorder(), request)
	if native == nil || !usableSession(*native, manager.Now()) {
		return session.AuthoritySession{}, sessionCheckError(store.err, session.ErrOIDCProvider)
	}
	if bind != nil {
		activity, err := bind(native.ID)
		if err != nil {
			return session.AuthoritySession{}, err
		}
		if activity {
			renew := func(current dexstorage.AuthSession) (dexstorage.AuthSession, error) {
				if err := ctx.Err(); err != nil {
					return current, err
				}
				now := manager.Now()
				if !usableSession(current, now) || current.ID != native.ID || current.UserID != native.UserID ||
					current.ConnectorID != native.ConnectorID || subtle.ConstantTimeCompare([]byte(current.Secret), []byte(native.Secret)) != 1 {
					return current, session.ErrSessionExpired
				}
				if now.After(current.LastActivity) {
					current.LastActivity = now
					current.IdleExpiry = manager.IdleExpiry(now)
					current.ClientStates[clientID].LastActivity = now
				}
				*native = current
				return current, nil
			}
			err := r.application.LockSessionActivity(ctx, native.ID, func() error {
				return manager.Storage.UpdateAuthSession(ctx, native.ID, renew)
			})
			if err != nil {
				return session.AuthoritySession{}, sessionCheckError(err, session.ErrActivityUnavailable)
			}
		}
		if !usableSession(*native, manager.Now()) {
			return session.AuthoritySession{}, session.ErrSessionExpired
		}
	}
	return session.AuthoritySession{ID: native.ID, Provider: native.ConnectorID, AccountID: native.UserID,
		IdleExpiresAt: native.IdleExpiry, AbsoluteExpiresAt: native.AbsoluteExpiry}, nil
}

func sessionCheckError(err, unavailable error) error {
	if err == nil || errors.Is(err, dexstorage.ErrNotFound) || errors.Is(err, db.ErrSessionNotFound) || errors.Is(err, session.ErrSessionExpired) {
		return session.ErrSessionExpired
	}
	return unavailable
}

// Izena requires both deadlines, treats their exact instants as expired, and
// accepts only browser sessions that authenticated its relying-party client.
func usableSession(native dexstorage.AuthSession, now time.Time) bool {
	return native.ClientStates[clientID] != nil && native.AbsoluteExpiry.After(now) && native.IdleExpiry.After(now)
}

// Preserve Dex lookup failures and leave expired rows to its garbage collector.
// A stale validation snapshot must never delete recently refreshed sessions.
type sessionValidationStorage struct {
	dexstorage.Storage
	err error
}

func (s *sessionValidationStorage) GetAuthSession(ctx context.Context, id string) (dexstorage.AuthSession, error) {
	native, err := s.Storage.GetAuthSession(ctx, id)
	s.err = err
	return native, err
}

func (*sessionValidationStorage) DeleteAuthSession(context.Context, string) error { return nil }

// RevokeBrowserSession removes the native session identified by a verified browser proof.
func (r *Runtime) RevokeBrowserSession(ctx context.Context, id string) error {
	current := r.currentIssuer()
	if current == nil {
		return session.ErrOIDCProvider
	}
	return deleteNativeSession(ctx, current.store, id)
}

// RevokeIdentitySessions covers every native session for the verified provider
// account, including sessions which never completed an Izena callback.
func (r *Runtime) RevokeIdentitySessions(ctx context.Context, user db.UserRecord) error {
	local := user.IdentityProvider == dexconnectors.LocalConnector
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
			return connectorID == dexconnectors.LocalConnector && upstreamID == localID
		}
		return claims.UpstreamKey(r.issuerURL, connectorID, upstreamID) == [sha256.Size]byte(user.UpstreamKey)
	})
}

func revokeMatchingSessions(ctx context.Context, store dexstorage.Storage, matches func(string, string) bool) error {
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
	if err := store.DeleteAuthSession(ctx, id); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
		return session.ErrOIDCProvider
	}
	return nil
}
