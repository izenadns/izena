package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
)

type lifecycleLockContextKey struct{}
type lifecycleContextLocker struct{ testPasswordLocker }

func (l *lifecycleContextLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	return l.testPasswordLocker.Lock(ctx, func(ctx context.Context) error { return fn(context.WithValue(ctx, lifecycleLockContextKey{}, true)) })
}

func TestUserLifecycleCleanupRunsUnderLockAndFailsClosed(t *testing.T) {
	for _, enable := range []bool{false, true} {
		t.Run(map[bool]string{false: "disable", true: "enable"}[enable], func(t *testing.T) {
			f := newUserLifecycleFixture(t)
			if enable {
				f.setStatus(t, f.first, "disabled")
			}
			f.service.locker = &lifecycleContextLocker{}
			user, resource := authz.User(f.first.String()), authz.Environment("environment-1")
			if err := f.relationships.Ensure(t.Context(), user, authz.RelationViewer, resource); err != nil {
				t.Fatal(err)
			}
			failure := errors.New("credential cleanup unavailable")
			calls := 0
			f.credentials.before = func(ctx context.Context, id uuid.UUID) error {
				calls++
				current, err := f.users.UserByID(ctx, id)
				if ctx.Value(lifecycleLockContextKey{}) != true || err != nil || current.Status != "disabled" || !f.relationships.has(user, authz.RelationViewer, resource) {
					t.Fatal("cleanup escaped the lock, ran while active, or lost role assignments")
				}
				return failure
			}
			change := f.service.Disable
			if enable {
				change = f.service.Enable
			}
			if _, err := change(t.Context(), f.actor, f.first); !errors.Is(err, failure) {
				t.Fatal("cleanup failure was hidden", err)
			}
			if f.users.users[0].Status != "disabled" {
				t.Fatal("cleanup failure enabled the user")
			}
			failure = nil
			if _, err := change(t.Context(), f.actor, f.first); err != nil || calls != 2 {
				t.Fatal("retry did not finish credential cleanup", err)
			}
		})
	}
}

func TestUserLifecycleRetentionFailureDoesNotRevokeCredentials(t *testing.T) {
	f := newUserLifecycleFixture(t)
	f.relationships.ownerRetentionErr = authz.ErrLastOwner
	if _, err := f.service.Disable(t.Context(), f.actor, f.first); !errors.Is(err, authz.ErrLastOwner) || f.credentials.calls != 0 || f.users.users[0].Status != "active" {
		t.Fatal("last-owner rejection changed identity or credentials", err)
	}
}

func TestUserLifecycleRevalidatesAuthorityUnderLock(t *testing.T) {
	for _, operation := range []string{"disable", "enable", "delete"} {
		t.Run(operation, func(t *testing.T) {
			f := newUserLifecycleFixture(t)
			if operation == "enable" {
				f.setStatus(t, f.first, "disabled")
			}
			original := f.users.users[0].Status
			f.service.locker = &lifecycleContextLocker{}
			f.service.authorizer = userAuthorizerFake{check: func(ctx context.Context) error {
				if ctx.Value(lifecycleLockContextKey{}) == true {
					return authz.ErrForbidden
				}
				return nil
			}}
			var err error
			switch operation {
			case "disable":
				_, err = f.service.Disable(t.Context(), f.actor, f.first)
			case "enable":
				_, err = f.service.Enable(t.Context(), f.actor, f.first)
			case "delete":
				err = f.service.Delete(t.Context(), f.actor, f.first)
			}
			if !errors.Is(err, authz.ErrForbidden) || f.users.users[0].Status != original || f.credentials.calls != 0 || len(f.credentials.deleted) != 0 {
				t.Fatal("a revoked actor changed identity state or credentials", err)
			}
		})
	}
}
