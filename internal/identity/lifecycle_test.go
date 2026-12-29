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

func TestUserLifecycleRevalidatesAuthorityUnderLock(t *testing.T) {
	for _, operation := range []string{"disable", "enable", "delete"} {
		t.Run(operation, func(t *testing.T) {
			original := "active"
			if operation == "enable" {
				original = "disabled"
			}
			f := newUserLifecycleFixture(t, original)
			f.service.authorizer = userAuthorizerFake{check: func(ctx context.Context) error {
				if locking.MutationLockHeld(ctx) {
					return authz.ErrForbidden
				}
				return nil
			}}
			var err error
			switch operation {
			case "disable":
				_, err = f.service.Disable(t.Context(), f.actor, f.id)
			case "enable":
				_, err = f.service.Enable(t.Context(), f.actor, f.id)
			case "delete":
				err = f.service.Delete(t.Context(), f.actor, f.id)
			}
			if !errors.Is(err, authz.ErrForbidden) || len(f.users.users) != 1 || f.users.users[0].Status != original ||
				len(f.relationships.removals) != 0 || f.credentials.calls != 0 || len(f.credentials.deleted) != 0 {
				t.Fatal("a revoked actor changed identity state, grants or credentials", err)
			}
		})
	}
}

func TestUserServiceStatusChangesReauthorizeAndRevokeSessions(t *testing.T) {
	f := newUserLifecycleFixture(t, "active")
	checks := 0
	f.service.authorizer = userAuthorizerFake{check: func(ctx context.Context) error {
		if !locking.MutationLockHeld(ctx) {
			t.Fatal("user mutation authorized before acquiring its lock")
		}
		checks++
		return nil
	}}
	change := func(apply func(context.Context, authz.Principal, uuid.UUID) (db.UserRecord, error), status string, revocations int) {
		t.Helper()
		checks, f.credentials.calls = 0, 0
		user, err := apply(t.Context(), f.actor, f.id)
		if err != nil || user.Status != status || f.users.users[0].Status != status {
			t.Fatalf("change to %s returned %q, stored %q: %v", status, user.Status, f.users.users[0].Status, err)
		}
		if checks != 1 || f.credentials.calls != revocations {
			t.Fatalf("change to %s performed %d checks and %d revocations, want 1 and %d", status, checks, f.credentials.calls, revocations)
		}
		if len(f.relationships.removals) != 0 {
			t.Fatal("changing status removed retained grants")
		}
	}
	change(f.service.Disable, "disabled", 1)
	// Retrying cleanup must not subtract an already inactive administrator.
	f.relationships.retentionErr = authz.ErrLastGlobalAdmin
	change(f.service.Disable, "disabled", 1)
	change(f.service.Enable, "active", 1)
	change(f.service.Enable, "active", 0)
}

func TestUserServiceRejectsChangesWhileDeletionIsInProgress(t *testing.T) {
	f := newUserLifecycleFixture(t, db.IdentityStatusDeleting)
	if _, err := f.service.Enable(t.Context(), f.actor, f.id); !errors.Is(err, ErrUserDeleting) {
		t.Fatalf("Enable() = %v, want deletion conflict", err)
	}
	name := "Updated"
	if _, err := f.service.UpdateDisplayName(t.Context(), f.actor, f.id, name); !errors.Is(err, ErrUserDeleting) {
		t.Errorf("profile update during deletion = %v, want conflict", err)
	}
	if err := f.service.ResetPassword(t.Context(), f.actor, f.id, []byte(uuid.NewString())); !errors.Is(err, ErrUserDeleting) {
		t.Errorf("password reset during deletion = %v, want conflict", err)
	}
	if _, err := f.service.Disable(t.Context(), f.actor, f.id); !errors.Is(err, ErrUserDeleting) {
		t.Errorf("disable during deletion = %v, want conflict", err)
	}
	if f.users.users[0].Status != db.IdentityStatusDeleting || f.credentials.calls != 0 {
		t.Fatal("enabling a user being deleted changed its state or credentials")
	}
}

func TestUserLifecycleRetentionFailureDoesNotRevokeCredentials(t *testing.T) {
	for _, failure := range []error{authz.ErrLastOwner, authz.ErrLastGlobalAdmin} {
		f := newUserLifecycleFixture(t, "active")
		f.relationships.retentionErr = failure
		if _, err := f.service.Disable(t.Context(), f.actor, f.id); !errors.Is(err, failure) {
			t.Fatal("disable lost the retention error", err)
		}
		if err := f.service.Delete(t.Context(), f.actor, f.id); !errors.Is(err, failure) {
			t.Fatal("delete lost the retention error", err)
		}
		if len(f.users.users) != 1 || f.users.users[0].Status != "active" || len(f.relationships.removals) != 0 ||
			f.credentials.calls != 0 || len(f.credentials.deleted) != 0 {
			t.Fatal("retention rejection changed identity, grants or credentials")
		}
	}
}
