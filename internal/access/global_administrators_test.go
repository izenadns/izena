package access

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type administratorTestRelationships struct {
	accessTestRelationships
	writes int
	err    error
}

func (r *administratorTestRelationships) EnsureGlobalAdministrator(context.Context, authz.Principal) error {
	r.writes++
	return r.err
}

func (r *administratorTestRelationships) DeleteGlobalAdministrator(context.Context, authz.Principal) error {
	r.writes++
	return r.err
}

func TestGlobalAdministratorServiceAuthorizesServiceAccountActor(t *testing.T) {
	actor, target := authz.ServiceAccount(uuid.NewString()), authz.User(uuid.NewString())
	var authorized authz.Principal
	relationships := &administratorTestRelationships{}
	service, err := NewService(accessTestAuthorizer{actor: &authorized}, relationships, &accessTestDirectory{}, accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RevokeGlobalAdministrator(t.Context(), actor, target); err != nil {
		t.Fatal(err)
	}
	if authorized != actor || relationships.writes != 1 {
		t.Fatal("global administrator removal did not authorize the service-account actor")
	}
	service.authorizer = accessTestAuthorizer{deny: true}
	if err := service.RevokeGlobalAdministrator(t.Context(), actor, target); !errors.Is(err, authz.ErrForbidden) || relationships.writes != 1 {
		t.Fatal("an unauthorized actor changed global administrators", err)
	}
}

func TestGlobalAdministratorMutationRechecksActorAfterWaitingForLock(t *testing.T) {
	for _, actor := range []authz.Principal{authz.User(uuid.NewString()), authz.ServiceAccount(uuid.NewString())} {
		for _, operation := range []string{"grant", "revoke"} {
			t.Run(string(actor.Kind)+"/"+operation, func(t *testing.T) {
				status := accessTestStatus{disabled: map[string]bool{}}
				authorizer, err := authz.NewRequestAuthorizer(accessTestAuthorizer{}, status, unavailableTestCredential, nil)
				if err != nil {
					t.Fatal(err)
				}
				relationships := &administratorTestRelationships{}
				locker := accessTestLocker{before: func() { status.disabled[actor.ID] = true }}
				service, err := NewService(authorizer, relationships, &accessTestDirectory{}, locker, accessTestZoneCatalog{})
				if err != nil {
					t.Fatal(err)
				}
				change := service.GrantGlobalAdministrator
				if operation == "revoke" {
					change = service.RevokeGlobalAdministrator
				}
				if err := change(t.Context(), actor, authz.User(uuid.NewString())); !errors.Is(err, authz.ErrForbidden) || relationships.writes != 0 {
					t.Fatal("an actor disabled while waiting changed global administrators", err)
				}
			})
		}
	}
}

func TestGlobalAdministratorServiceRetainsIdentitySafeguards(t *testing.T) {
	actor, userID := authz.User(uuid.NewString()), uuid.New()
	target := authz.User(userID.String())
	directory := &accessTestDirectory{users: map[uuid.UUID]db.UserRecord{userID: {ID: userID, DisplayName: "Operator", Email: "operator@example.test", Status: "active"}}}
	relationships := &administratorTestRelationships{accessTestRelationships: accessTestRelationships{admins: []authz.Principal{target}}}
	service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, accessTestZoneCatalog{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.RevokeGlobalAdministrator(t.Context(), actor, actor); !errors.Is(err, authz.ErrForbidden) || relationships.writes != 0 {
		t.Fatal("an administrator revoked its own grant", err)
	}
	if err := service.GrantGlobalAdministrator(t.Context(), actor, authz.User(uuid.NewString())); !errors.Is(err, ErrNotFound) || relationships.writes != 0 {
		t.Fatal("a missing user received a global administrator grant", err)
	}
	user := directory.users[userID]
	user.Status = "disabled"
	directory.users[userID] = user
	if err := service.GrantGlobalAdministrator(t.Context(), actor, target); !errors.Is(err, ErrDisabled) || relationships.writes != 0 {
		t.Fatal("a disabled user received a global administrator grant", err)
	}
	user.Status = "active"
	directory.users[userID] = user
	if err := service.GrantGlobalAdministrator(t.Context(), actor, target); err != nil || relationships.writes != 1 {
		t.Fatal("an active user could not receive a global administrator grant", err)
	}
	relationships.err = authz.ErrLastGlobalAdmin
	if err := service.RevokeGlobalAdministrator(t.Context(), actor, target); !errors.Is(err, authz.ErrLastGlobalAdmin) {
		t.Fatal("last-administrator protection was lost", err)
	}
	items, err := service.ListGlobalAdministrators(t.Context(), actor)
	if err != nil || len(items) != 1 || items[0].Principal != target || items[0].Name != "Operator" || items[0].Email != "operator@example.test" {
		t.Fatal("administrator directory metadata was not resolved", items, err)
	}
	delete(directory.users, userID)
	if _, err := service.ListGlobalAdministrators(t.Context(), actor); !errors.Is(err, ErrDirectory) {
		t.Fatal("a directory failure was not preserved", err)
	}
}

func TestGlobalAdministratorServiceAppliesPrincipalEligibility(t *testing.T) {
	unavailable := errors.New("principal directory unavailable")
	for _, test := range []struct {
		name      string
		kind      authz.PrincipalKind
		status    string
		lookupErr error
		wantErr   error
	}{
		{name: "active service account", kind: authz.PrincipalServiceAccount, status: "active"},
		{name: "disabled service account", kind: authz.PrincipalServiceAccount, status: "disabled", wantErr: ErrDisabled},
		{name: "deleting service account", kind: authz.PrincipalServiceAccount, status: db.IdentityStatusDeleting, wantErr: ErrDisabled},
		{name: "missing service account", kind: authz.PrincipalServiceAccount, lookupErr: db.ErrServiceAccountNotFound, wantErr: ErrNotFound},
		{name: "service account directory unavailable", kind: authz.PrincipalServiceAccount, lookupErr: unavailable, wantErr: unavailable},
		{name: "active user", kind: authz.PrincipalUser, status: "active"},
		{name: "disabled user", kind: authz.PrincipalUser, status: "disabled", wantErr: ErrDisabled},
		{name: "deleting user", kind: authz.PrincipalUser, status: db.IdentityStatusDeleting, wantErr: ErrDisabled},
		{name: "missing user", kind: authz.PrincipalUser, lookupErr: db.ErrUserNotFound, wantErr: ErrNotFound},
		{name: "user directory unavailable", kind: authz.PrincipalUser, lookupErr: unavailable, wantErr: unavailable},
		{name: "group remains eligible", kind: authz.PrincipalGroup},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := uuid.New()
			target := authz.Principal{Kind: test.kind, ID: id.String()}
			directory := &accessTestDirectory{
				users:     map[uuid.UUID]db.UserRecord{id: {ID: id, Status: test.status}},
				groups:    map[uuid.UUID]db.GroupRecord{id: {ID: id}},
				accounts:  map[uuid.UUID]db.ServiceAccountRecord{id: {ID: id, Status: test.status}},
				lookupErr: test.lookupErr,
			}
			relationships := &administratorTestRelationships{}
			service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, accessTestZoneCatalog{})
			if err != nil {
				t.Fatal(err)
			}
			if err := service.GrantGlobalAdministrator(t.Context(), authz.User(uuid.NewString()), target); !errors.Is(err, test.wantErr) {
				t.Fatalf("GrantGlobalAdministrator() error = %v, want %v", err, test.wantErr)
			}
			if test.wantErr != nil && relationships.writes != 0 {
				t.Fatal("an ineligible or unavailable principal received an administrator grant")
			}
		})
	}
}
