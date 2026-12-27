package access

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func TestGlobalAdministratorServiceAuthorizesServiceAccountActor(t *testing.T) {
	actor, target := authz.ServiceAccount(uuid.New()), authz.User(uuid.New())
	actor.CredentialID = uuid.New()
	var authorized authz.Principal
	relationships := &accessTestRelationships{}
	service, err := NewService(accessTestAuthorizer{actor: &authorized}, relationships, &accessTestDirectory{}, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetGlobalAdministrator(t.Context(), actor, target, false); err != nil {
		t.Fatal(err)
	}
	if authorized != actor || relationships.adminWrites != 1 {
		t.Fatal("global administrator removal did not authorize the service-account actor")
	}
	if err := service.SetGlobalAdministrator(t.Context(), actor, actor.Identity(), false); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("bearer revoked its own account grant", err)
	}
	for _, grant := range []bool{true, false} {
		if err := service.SetGlobalAdministrator(t.Context(), actor, actor, grant); !errors.Is(err, ErrInvalid) || relationships.adminWrites != 1 {
			t.Fatal("credential was used as a grant target", err)
		}
	}
}

func TestGlobalAdministratorMutationRechecksActorAfterWaitingForLock(t *testing.T) {
	for _, actor := range []authz.Principal{authz.User(uuid.New()), authz.ServiceAccount(uuid.New())} {
		if actor.Kind == authz.PrincipalServiceAccount {
			actor.CredentialID = uuid.New()
		}
		for _, test := range []struct {
			name       string
			grant      bool
			revokeRole bool
		}{
			{name: "grant/disabled", grant: true},
			{name: "revoke/disabled"},
			{name: "grant/role revoked", grant: true, revokeRole: true},
			{name: "revoke/role revoked", revokeRole: true},
		} {
			t.Run(string(actor.Kind)+"/"+test.name, func(t *testing.T) {
				enabled := true
				checker := &accessTestAuthorizer{}
				authorizer, err := authz.NewRequestAuthorizer(
					checker.ResourceRole,
					func(context.Context, authz.Principal) bool { return actor.CredentialID != uuid.Nil || enabled },
					func(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
						if !enabled {
							return db.APITokenRecord{}, db.ErrAPITokenNotFound
						}
						return db.APITokenRecord{ServiceAccountID: actor.ID, ID: id}, nil
					}, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := authorizer.RequireGlobalAdministrator(t.Context(), actor); err != nil {
					t.Fatal("actor lacked administrator access before waiting", err)
				}
				target := authz.User(uuid.New())
				directory := &accessTestDirectory{entries: []db.GrantIdentityRecord{{ID: target.ID, Kind: "user", Active: true}}}
				relationships := &accessTestRelationships{}
				locker := accessTestLocker{before: func() {
					if test.revokeRole {
						checker.deny = true
					} else {
						enabled = false
					}
				}}
				service, err := NewService(authorizer, relationships, directory, locker, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := service.SetGlobalAdministrator(t.Context(), actor, target, test.grant); !errors.Is(err, authz.ErrForbidden) || relationships.adminWrites != 0 {
					t.Fatalf("administrator change after losing access: writes=%d, error=%v", relationships.adminWrites, err)
				}
			})
		}
	}
}

func TestGlobalAdministratorServiceRetainsIdentitySafeguards(t *testing.T) {
	actor, userID := authz.User(uuid.New()), uuid.New()
	target := authz.User(userID)
	directory := &accessTestDirectory{entries: []db.GrantIdentityRecord{{ID: userID, Kind: "user", Name: "Operator", Email: "operator@example.test", Active: true}}}
	relationships := &accessTestRelationships{admins: []authz.Principal{target}}
	service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetGlobalAdministrator(t.Context(), actor, actor, false); !errors.Is(err, authz.ErrForbidden) || relationships.adminWrites != 0 {
		t.Fatal("an administrator revoked its own grant", err)
	}
	if err := service.SetGlobalAdministrator(t.Context(), actor, authz.User(uuid.New()), true); !errors.Is(err, ErrNotFound) || relationships.adminWrites != 0 {
		t.Fatal("a missing user received a global administrator grant", err)
	}
	directory.entries[0].Active = false
	if err := service.SetGlobalAdministrator(t.Context(), actor, target, true); !errors.Is(err, ErrDisabled) || relationships.adminWrites != 0 {
		t.Fatal("a disabled user received a global administrator grant", err)
	}
	directory.entries[0].Active = true
	if err := service.SetGlobalAdministrator(t.Context(), actor, target, true); err != nil || relationships.adminWrites != 1 {
		t.Fatal("an active user could not receive a global administrator grant", err)
	}
	relationships.adminErr = authz.ErrLastGlobalAdmin
	if err := service.SetGlobalAdministrator(t.Context(), actor, target, false); !errors.Is(err, authz.ErrLastGlobalAdmin) {
		t.Fatal("last-administrator protection was lost", err)
	}
	items, err := service.ListGlobalAdministrators(t.Context(), actor)
	if err != nil || len(items) != 1 || items[0].Kind != "user" || items[0].ID != userID || items[0].Name != "Operator" || items[0].Email != "operator@example.test" {
		t.Fatal("administrator directory metadata was not resolved", items, err)
	}
	directory.entries = nil
	if _, err := service.ListGlobalAdministrators(t.Context(), actor); !errors.Is(err, ErrDirectory) {
		t.Fatal("a directory failure was not preserved", err)
	}
}

func TestGlobalAdministratorServiceAppliesPrincipalEligibility(t *testing.T) {
	unavailable := errors.New("principal directory unavailable")
	for _, test := range []struct {
		name      string
		kind      authz.PrincipalKind
		active    bool
		missing   bool
		lookupErr error
		wantErr   error
	}{
		{name: "active service account", kind: authz.PrincipalServiceAccount, active: true},
		{name: "disabled service account", kind: authz.PrincipalServiceAccount, wantErr: ErrDisabled},
		{name: "missing service account", kind: authz.PrincipalServiceAccount, missing: true, wantErr: ErrNotFound},
		{name: "service account directory unavailable", kind: authz.PrincipalServiceAccount, lookupErr: unavailable, wantErr: unavailable},
		{name: "user directory unavailable", kind: authz.PrincipalUser, lookupErr: unavailable, wantErr: unavailable},
		{name: "group remains eligible", kind: authz.PrincipalGroup, active: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			id := uuid.New()
			target := authz.Principal{Kind: test.kind, ID: id}
			directory := &accessTestDirectory{err: test.lookupErr}
			if !test.missing {
				directory.entries = []db.GrantIdentityRecord{{ID: id, Kind: string(test.kind), Active: test.active}}
			}
			relationships := &accessTestRelationships{}
			service, err := NewService(accessTestAuthorizer{}, relationships, directory, accessTestLocker{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.SetGlobalAdministrator(t.Context(), authz.User(uuid.New()), target, true); !errors.Is(err, test.wantErr) {
				t.Fatalf("GrantGlobalAdministrator() error = %v, want %v", err, test.wantErr)
			}
			if directory.identityReads != 1 {
				t.Fatalf("target directory reads = %d, want 1", directory.identityReads)
			}
			wantWrites := 0
			if test.wantErr == nil {
				wantWrites = 1
			}
			if relationships.adminWrites != wantWrites {
				t.Fatalf("administrator writes = %d, want %d", relationships.adminWrites, wantWrites)
			}
		})
	}
}
