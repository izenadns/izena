package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func TestUserLifecycleRetriesCleanupWithoutSubtractingAnInactiveOwner(t *testing.T) {
	f := newUserLifecycleFixture(t)
	f.setStatus(t, f.first, "disabled")
	resource := authz.Environment("production")
	first, second := authz.User(f.first.String()), authz.User(f.second.String())
	for _, p := range []authz.Principal{first, second} {
		if err := f.relationships.Ensure(t.Context(), p, authz.RelationOwner, resource); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.service.Disable(t.Context(), f.actor, f.first); err != nil {
		t.Fatal(err)
	}
	if !f.relationships.has(first, authz.RelationOwner, resource) || f.credentials.calls != 1 {
		t.Fatal("retry did not retain the inactive owner's assignment and finish credential cleanup")
	}
}

func TestUserLifecycleEnableRestoresStateWithoutRecreatingMemberships(t *testing.T) {
	f := newUserLifecycleFixture(t)
	f.setStatus(t, f.first, "disabled")
	if _, err := f.service.Enable(t.Context(), f.actor, f.first); err != nil {
		t.Fatal(err)
	}
	memberships, err := f.relationships.ListMemberships(t.Context(), authz.User(f.first.String()))
	if err != nil || len(memberships) != 0 || f.users.users[0].Status != "active" {
		t.Fatal("enable changed role assignments", memberships, err)
	}
	if _, err := f.service.Enable(t.Context(), f.actor, f.first); err != nil || f.credentials.calls != 1 {
		t.Fatal("idempotent enable repeated credential cleanup", err)
	}
}

func TestUserLifecycleDisableAndEnableRetainAssignments(t *testing.T) {
	f := newUserLifecycleFixture(t)
	locked := false
	checks := 0
	f.service.locker = &testPasswordLocker{before: func() { locked = true }}
	f.service.authorizer = userAuthorizerFake{check: func(context.Context) error {
		if !locked {
			t.Fatal("user mutation authorized before acquiring its lock")
		}
		checks++
		return nil
	}}
	user := authz.User(f.first.String())
	resource := authz.Environment("environment-1")
	if err := f.relationships.Ensure(t.Context(), user, authz.RelationViewer, resource); err != nil {
		t.Fatal(err)
	}
	target := authz.ZoneTarget{ServerID: "server-1", ZoneID: "zone-1"}
	f.relationships.zoneGrants = []authz.Relationship{{Principal: user, Relation: authz.RelationViewer, Resource: authz.Zone(resource.ID, target), EnvironmentID: resource.ID, ServerID: target.ServerID, ZoneID: target.ZoneID}}
	if _, err := f.service.Disable(t.Context(), f.actor, f.first); err != nil {
		t.Fatal(err)
	}
	if f.users.users[0].Status != "disabled" || !f.relationships.has(user, authz.RelationViewer, resource) || len(f.relationships.zoneGrants) != 1 {
		t.Fatal("disable removed retained assignments")
	}
	locked = false
	if _, err := f.service.Enable(t.Context(), f.actor, f.first); err != nil {
		t.Fatal(err)
	}
	if f.users.users[0].Status != "active" || !f.relationships.has(user, authz.RelationViewer, resource) || len(f.relationships.zoneGrants) != 1 {
		t.Fatal("enable changed retained assignments")
	}
	if checks != 2 {
		t.Fatalf("disable and enable performed %d authorization checks; want one each", checks)
	}
}

func TestUserLifecycleRetriesPartialDeletionWhileInactive(t *testing.T) {
	f := newUserLifecycleFixture(t)
	user, resource := authz.User(f.first.String()), authz.Environment("environment-1")
	if err := f.relationships.Ensure(t.Context(), user, authz.RelationViewer, resource); err != nil {
		t.Fatal(err)
	}
	f.relationships.deleteFailAfterWrite = true
	if err := f.service.Delete(t.Context(), f.actor, f.first); err == nil || len(f.credentials.deleted) != 0 || f.users.users[0].Status != db.IdentityStatusDeleting {
		t.Fatal("partial deletion did not fence the user before relationship cleanup")
	}
	if err := f.service.Delete(t.Context(), f.actor, f.first); err != nil || len(f.credentials.deleted) != 1 || f.relationships.has(user, authz.RelationViewer, resource) {
		t.Fatal("retry did not complete deletion", err)
	}
	if _, err := f.users.UserByID(t.Context(), f.first); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatal("deleted user remains", err)
	}
}
