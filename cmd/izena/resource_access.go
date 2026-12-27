package main

import (
	"context"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
)

type resourceAccess struct {
	browserMutationLocker
	pool *db.Pool
}

// Resource reads recheck the issuing session without renewing it. Unsafe routes
// need a fresh proof for authorization, even when the operation is a probe.
func (l resourceAccess) WithResourceAccess(ctx context.Context, actor authz.Principal, check func(context.Context) error) error {
	principal, ok := requestPrincipal(ctx)
	if !ok || principal != actor {
		return authz.ErrForbidden
	}
	ctx = authz.FreshRead(ctx)
	if locking.MutationLockHeld(ctx) {
		return l.WithVerifiedSession(ctx, check)
	}
	if requiresMutationProof(ctx) {
		return l.pool.LockAdmission(ctx, func(ctx context.Context) error {
			return l.WithVerifiedSession(ctx, check)
		})
	}
	if actor.CredentialID == uuid.Nil {
		browser, ok := session.BrowserSessionFromContext(ctx)
		if !ok || authz.User(browser.User.ID) != actor {
			return authz.ErrForbidden
		}
		current, err := l.sessions.Recheck(ctx, browser)
		if err != nil {
			return mutationSessionError{err}
		}
		if current.User.MustChangePassword {
			return mutationSessionError{identity.ErrPasswordChangeRequired}
		}
		if current.User.Status != "active" {
			return authz.ErrForbidden
		}
	}
	return check(ctx)
}
