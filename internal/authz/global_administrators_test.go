package authz

import (
	"context"
	"errors"
	"testing"
)

func TestRelationshipAdapterProtectsLastEffectiveGlobalAdministrator(t *testing.T) {
	activity := &administratorCredentialActivity{}
	adapter, cleanup := newTestAdapter(t, activity)
	defer cleanup()
	ctx := context.Background()
	if err := adapter.EnsureGlobalAdministrator(ctx, User("admin-user")); err != nil {
		t.Fatalf("EnsureGlobalAdministrator(user) error = %v", err)
	}
	if err := adapter.ensureGlobalAdminRetainedAfterRemoval(ctx, User("admin-user")); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("ensureGlobalAdminRetainedAfterRemoval(user) = %v, want ErrLastGlobalAdmin", err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, ServiceAccount("admin-sa")); err != nil {
		t.Fatalf("EnsureGlobalAdministrator(service account) error = %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, User("admin-user")); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("revoking user with tokenless service account = %v, want last-administrator denial", err)
	}
	if err := adapter.ensureGlobalAdminRetainedAfterRemoval(ctx, User("admin-user")); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("disabling user with tokenless service account = %v, want last-administrator denial", err)
	}
	activity.hasCredential = true
	if err := adapter.ensureGlobalAdminRetainedAfterRemoval(ctx, User("admin-user")); err != nil {
		t.Fatalf("removing user with service-account fallback = %v, want nil", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, User("admin-user")); err != nil {
		t.Fatalf("DeleteGlobalAdministrator(user) error = %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, ServiceAccount("admin-sa")); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("DeleteGlobalAdministrator(last service account) = %v, want ErrLastGlobalAdmin", err)
	}
}

func TestRelationshipAdapterDoesNotCountDisabledGlobalAdministrators(t *testing.T) {
	user := User("admin-user")
	serviceAccount := ServiceAccount("admin-sa")
	adapter, cleanup := newTestAdapter(t, relationshipActivityFake{user: true, serviceAccount: false})
	defer cleanup()
	if err := adapter.EnsureGlobalAdministrator(context.Background(), user); err != nil {
		t.Fatalf("EnsureGlobalAdministrator(user) error = %v", err)
	}
	if err := adapter.EnsureGlobalAdministrator(context.Background(), serviceAccount); err != nil {
		t.Fatalf("EnsureGlobalAdministrator(service account) error = %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(context.Background(), user); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("DeleteGlobalAdministrator(active user) = %v, want last-effective-admin denial", err)
	}
	if err := adapter.ensureGlobalAdminRetainedAfterRemoval(context.Background(), user); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("ensureGlobalAdminRetainedAfterRemoval(user) = %v, want last-effective-admin denial", err)
	}
}
