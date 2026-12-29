package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

func TestUserDeletionCleansCredentialsBeforeRemovingTheDirectoryRecord(t *testing.T) {
	for _, provider := range []string{"local", "oidc"} {
		t.Run(provider, func(t *testing.T) {
			id := uuid.New()
			repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: provider, ID: id, Email: "delete@example.test", Status: "active"}}}
			passwords := &userPasswordFake{}
			revoker := &userSessionRevokerFake{}
			locked := false
			checks := 0
			locker := &testPasswordLocker{before: func() { locked = true }}
			authorizer := userAuthorizerFake{check: func(context.Context) error {
				if !locked {
					t.Fatal("user deletion authorized before acquiring its lock")
				}
				checks++
				return nil
			}}
			relationships := &userRelationshipsFake{}
			service, err := NewUserService(repository, passwords, authorizer, relationships, revoker, []string{"local"}, locker)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Delete(t.Context(), authz.User(uuid.New()), id); err != nil {
				t.Fatal(err)
			}
			if checks != 1 {
				t.Fatalf("deletion performed %d authorization checks, want one", checks)
			}
			if _, err := repository.UserByID(t.Context(), id); !errors.Is(err, db.ErrUserNotFound) {
				t.Fatal("deleted user remains available")
			}
			if len(relationships.removals) != 1 || relationships.removals[0] != authz.User(id) {
				t.Fatal("user relationships were not deleted")
			}
			if len(revoker.deleted) != 1 || revoker.deleted[0] != id {
				t.Fatal("user credentials were not deleted")
			}
			want := 0
			if provider == "local" {
				want = 1
			}
			if len(passwords.deleted) != want {
				t.Fatal("password cleanup did not respect provider ownership")
			}
		})
	}
}

func TestUserDeletionFailsClosedAndCanBeRetried(t *testing.T) {
	f := newUserLifecycleFixture(t, "active")
	f.credentials.err = errors.New("credential cleanup failed")
	f.credentials.before = func(ctx context.Context, id uuid.UUID) {
		current, err := f.users.UserByID(ctx, id)
		if !locking.MutationLockHeld(ctx) || err != nil || id != f.id || current.Status != db.IdentityStatusDeleting ||
			len(f.relationships.removals) == 0 || f.relationships.removals[0] != authz.User(id) {
			t.Fatal("credential cleanup ran before the user lost access")
		}
	}
	if err := f.service.Delete(t.Context(), f.actor, f.id); !errors.Is(err, f.credentials.err) {
		t.Fatal("cleanup failure was hidden", err)
	}
	retained, err := f.users.UserByID(t.Context(), f.id)
	if err != nil || retained.Status != db.IdentityStatusDeleting {
		t.Fatal("partial deletion did not retain an inactive retryable user", err)
	}
	f.credentials.err = nil
	if err := f.service.Delete(t.Context(), f.actor, f.id); err != nil {
		t.Fatal("deletion could not be retried", err)
	}
	if _, err := f.users.UserByID(t.Context(), f.id); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("retried deletion left the user available: %v", err)
	}
}

func TestUserLifecycleRetriesPartialDeletionWhileInactive(t *testing.T) {
	f := newUserLifecycleFixture(t, "active")
	f.relationships.deleteErr = authz.ErrWriteUnconfirmed
	if err := f.service.Delete(t.Context(), f.actor, f.id); !errors.Is(err, authz.ErrWriteUnconfirmed) ||
		len(f.credentials.deleted) != 0 || f.users.users[0].Status != db.IdentityStatusDeleting {
		t.Fatal("partial deletion did not fence the user before relationship cleanup", err)
	}
	f.relationships.deleteErr = nil
	f.relationships.retentionErr = authz.ErrLastGlobalAdmin
	if err := f.service.Delete(t.Context(), f.actor, f.id); err != nil || len(f.credentials.deleted) != 1 ||
		len(f.relationships.removals) != 2 || f.relationships.removals[1] != authz.User(f.id) {
		t.Fatal("retry did not complete deletion", err)
	}
	if _, err := f.users.UserByID(t.Context(), f.id); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatal("deleted user remains", err)
	}
}

func TestUserLifecycleCleanupRunsUnderLockAndFailsClosed(t *testing.T) {
	for _, tc := range []struct{ operation, initial, want string }{
		{"disable", "active", "disabled"},
		{"enable", "disabled", "active"},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			f := newUserLifecycleFixture(t, tc.initial)
			change := f.service.Disable
			if tc.operation == "enable" {
				change = f.service.Enable
			}
			f.credentials.before = func(ctx context.Context, id uuid.UUID) {
				user, err := f.users.UserByID(ctx, id)
				if !locking.MutationLockHeld(ctx) || err != nil || user.Status != "disabled" || len(f.relationships.removals) != 0 {
					t.Fatal("cleanup escaped the lock, ran while active, or removed grants")
				}
			}
			f.credentials.err = db.ErrQuery
			if _, err := change(t.Context(), f.actor, f.id); !errors.Is(err, db.ErrQuery) || f.users.users[0].Status != "disabled" {
				t.Fatal("cleanup failure was hidden or left the user active", err)
			}
			f.credentials.err = nil
			if user, err := change(t.Context(), f.actor, f.id); err != nil || user.Status != tc.want || f.credentials.calls != 2 {
				t.Fatal("retry did not finish session cleanup", err)
			}
		})
	}
}
