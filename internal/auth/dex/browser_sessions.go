package dex

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"

	dexconnectors "github.com/dexidp/dex/server/connectors"
	dexsession "github.com/dexidp/dex/server/session"
	"github.com/dexidp/dex/server/tokens"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
)

type browserSessionAuthority struct {
	manager *dexsession.Manager
	locker  StartupLocker
}

func (a *browserSessionAuthority) current(ctx context.Context, proof string, activity bool) (session.AuthoritySession, error) {
	var result session.AuthoritySession
	if a == nil || a.manager == nil {
		return result, session.ErrOIDCProvider
	}
	if proof == "" || len(proof) > 16384 {
		return result, session.ErrSessionExpired
	}
	request := &http.Request{Header: make(http.Header)}
	request.AddCookie(&http.Cookie{Name: a.manager.Config.CookieName, Value: proof}) //nolint:gosec // This models an incoming Cookie header.
	id, secret, ok := a.manager.ParseCookie(request)
	if !ok {
		return result, session.ErrSessionExpired
	}
	var native dexstorage.AuthSession
	check := func(value dexstorage.AuthSession) error {
		now := a.manager.Now()
		if subtle.ConstantTimeCompare([]byte(value.Secret), []byte(secret)) != 1 ||
			!value.AbsoluteExpiry.After(now) || !value.IdleExpiry.After(now) ||
			value.ClientStates[clientID] == nil {
			return session.ErrSessionExpired
		}
		return nil
	}
	var err error
	if activity {
		digest := sha256.Sum256([]byte("izena:dex:activity:" + id))
		lockKey := int64(0x495a)
		for _, part := range digest[:6] {
			lockKey = lockKey<<8 | int64(part)
		}
		err = a.locker.WithAdvisoryLock(ctx, lockKey, func(ctx context.Context) error {
			return a.manager.Storage.UpdateAuthSession(ctx, id, func(value dexstorage.AuthSession) (dexstorage.AuthSession, error) {
				if checkErr := check(value); checkErr != nil {
					return value, checkErr
				}
				now := a.manager.Now()
				if now.After(value.LastActivity) {
					value.LastActivity = now
					value.IdleExpiry = a.manager.IdleExpiry(now)
					value.ClientStates[clientID].LastActivity = now
				}
				native = value
				return value, nil
			})
		})
	} else {
		native, err = a.manager.Storage.GetAuthSession(ctx, id)
		if err == nil {
			err = check(native)
		}
	}
	if errors.Is(err, dexstorage.ErrNotFound) || errors.Is(err, session.ErrSessionExpired) {
		return result, session.ErrSessionExpired
	}
	if err != nil {
		return result, session.ErrOIDCProvider
	}
	subject, err := tokens.GenSubject(native.UserID, native.ConnectorID)
	if err != nil {
		return result, session.ErrOIDCProvider
	}
	return session.AuthoritySession{ID: native.ID, Subject: subject, IdleExpiresAt: native.IdleExpiry, AbsoluteExpiresAt: native.AbsoluteExpiry}, nil
}

func (r *Runtime) CurrentSession(ctx context.Context, proof string, activity bool) (session.AuthoritySession, error) {
	if r == nil {
		return session.AuthoritySession{}, session.ErrOIDCProvider
	}
	r.mu.RLock()
	authority := r.browserSessions
	r.mu.RUnlock()
	return authority.current(ctx, proof, activity)
}

// RevokeBrowserSession removes the native session identified by a verified browser proof.
func (r *Runtime) RevokeBrowserSession(ctx context.Context, id string) error {
	if !r.ready() {
		return session.ErrOIDCProvider
	}
	store, err := r.storage.storeBackend()
	if err != nil {
		return session.ErrOIDCProvider
	}
	if err := store.DeleteAuthSession(ctx, id); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
		return session.ErrOIDCProvider
	}
	return nil
}

// RevokeLocalUserSessions matches the original user ID in Dex's local connector.
func (r *Runtime) RevokeLocalUserSessions(ctx context.Context, userID uuid.UUID) error {
	localID := userID.String()
	return r.revokeSessions(ctx, func(connectorID, upstreamID string) bool {
		return connectorID == dexconnectors.LocalConnector && upstreamID == localID
	})
}

// RevokeIdentitySessions covers every native session for the verified provider
// account, including sessions which never completed an Izena callback.
func (r *Runtime) RevokeIdentitySessions(ctx context.Context, key [sha256.Size]byte) error {
	return r.revokeSessions(ctx, func(connectorID, upstreamID string) bool {
		return claims.UpstreamKey(r.issuerURL, connectorID, upstreamID) == key
	})
}

func (r *Runtime) revokeSessions(ctx context.Context, matches func(string, string) bool) error {
	if !r.ready() {
		return session.ErrOIDCProvider
	}
	store, err := r.storage.storeBackend()
	if err != nil {
		return session.ErrOIDCProvider
	}
	if err := revokeMatchingSessions(ctx, store, matches); err != nil {
		return session.ErrOIDCProvider
	}
	return nil
}

func revokeMatchingSessions(ctx context.Context, store dexstorage.Storage, matches func(string, string) bool) error {
	sessions, err := store.ListAuthSessions(ctx)
	if err != nil {
		return err
	}
	for _, native := range sessions {
		if matches(native.ConnectorID, native.UserID) {
			if err := store.DeleteAuthSession(ctx, native.ID); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
				return err
			}
		}
	}
	return nil
}
