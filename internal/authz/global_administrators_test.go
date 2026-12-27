package authz

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestRelationshipAdapterProtectsLastEffectiveGlobalAdministrator(t *testing.T) {
	ctx := t.Context()
	activity := &administratorCredentialActivity{}
	adapter := newTestAdapter(t, activity)
	owner, account := User(uuid.New()), ServiceAccount(uuid.New())
	if err := adapter.EnsureGlobalAdministrator(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.checkGlobalAdminRemoval(ctx, owner, false); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatal("allowed removal of the sole administrator", err)
	}
	if err := adapter.EnsureGlobalAdministrator(ctx, account); err != nil {
		t.Fatal(err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatal("account without credential counted as a survivor", err)
	}
	if _, err := adapter.checkGlobalAdminRemoval(ctx, owner, false); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatal("allowed disabling the only usable administrator", err)
	}
	activity.lookupErr = db.ErrUserNotFound
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); !errors.Is(err, ErrAuthorizationStore) || errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("survivor lookup failure appeared to identify the removal target: %v", err)
	}
	activity.lookupErr = nil
	activity.hasCredential = true
	if _, err := adapter.checkGlobalAdminRemoval(ctx, owner, false); err != nil {
		t.Fatal("service account with an active credential was ignored", err)
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, eligible := range []*bool{nil, &activity.hasCredential} {
		if _, err := adapter.AffectedOwnerEnvironments(ctx, account, eligible); !errors.Is(err, ErrLastGlobalAdmin) {
			t.Fatal("allowed last service administrator removal", err)
		}
	}
	if err := adapter.DeleteGlobalAdministrator(ctx, account); !errors.Is(err, ErrLastGlobalAdmin) {
		t.Fatal("allowed revoking the last service administrator", err)
	}
	activity.hasCredential = false
	if _, err := adapter.AffectedOwnerEnvironments(ctx, account, nil); err != nil {
		t.Fatal("retrying cleanup of an inactive administrator", err)
	}
	activity.lookupErr = db.ErrUserNotFound
	if _, err := adapter.AffectedOwnerEnvironments(ctx, account, new(false)); err != nil {
		t.Fatal("known ineligible administrator required another lookup", err)
	}
	if _, err := adapter.AffectedOwnerEnvironments(ctx, account, nil); !errors.Is(err, ErrAuthorizationStore) || errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("administrator eligibility lookup failure: %v", err)
	}
	activity.lookupErr, activity.hasCredential = nil, true
	if err := adapter.EnsureGlobalAdministrator(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.AffectedOwnerEnvironments(ctx, account, nil); err != nil {
		t.Fatal(err)
	}
}
