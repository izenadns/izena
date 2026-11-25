package authz

import (
	"context"
	"errors"
	"testing"
)

func TestRelationshipAdapterProtectsLastEffectiveGlobalAdministrator(t *testing.T) {
	activity := &administratorCredentialActivity{}
	adapter := newTestAdapter(t, activity)
	ctx := context.Background()
	if err := adapter.EnsureGlobalAdministrator(ctx, User(testID("admin-user"))); err != nil {
		t.Fatalf("EnsureGlobalAdministrator(user) error = %v", err)
	}
	if _, err := adapter.checkGlobalAdminRemoval(ctx, User(testID("admin-user")), false); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("removing the sole administrator identity = %v, want ErrLastGlobalAdmin", err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, ServiceAccount(testID("admin-sa"))); err != nil {
		t.Fatalf("EnsureGlobalAdministrator(service account) error = %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, User(testID("admin-user"))); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("revoking user with tokenless service account = %v, want last-administrator denial", err)
	}
	if _, err := adapter.checkGlobalAdminRemoval(ctx, User(testID("admin-user")), false); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("disabling user with tokenless service account = %v, want last-administrator denial", err)
	}
	activity.hasCredential = true
	if _, err := adapter.checkGlobalAdminRemoval(ctx, User(testID("admin-user")), false); err != nil {
		t.Fatalf("removing user with service-account fallback = %v, want nil", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, User(testID("admin-user"))); err != nil {
		t.Fatalf("DeleteGlobalAdministrator(user) error = %v", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, ServiceAccount(testID("admin-sa"))); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatalf("DeleteGlobalAdministrator(last service account) = %v, want ErrLastGlobalAdmin", err)
	}
}
