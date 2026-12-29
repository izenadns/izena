//go:build integration

package identity_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/identity"
)

type integrationBrowserUser authz.Principal

func (actor integrationBrowserUser) AllowsBrowserPrincipal(_ context.Context, principal authz.Principal) bool {
	return authz.Principal(actor) == principal
}

func TestUserLifecycleUsesDatabaseAndOpenFGA(t *testing.T) {
	ctx := context.Background()
	databaseURL, engine := db.TestDatabase(t)
	projectPool := dbtest.OpenWithParents(t, databaseURL, 4)

	providers := []string{"oidc"}
	directory, err := identity.NewDirectory(projectPool, providers)
	if err != nil {
		t.Fatalf("identity.NewDirectory() error = %v", err)
	}
	authorizationRuntime, err := authz.NewRuntime(projectPool, databaseURL, 20*time.Second, directory)
	if err != nil {
		t.Fatalf("authz.NewRuntime() error = %v", err)
	}
	if err := authorizationRuntime.Start(ctx); err != nil {
		t.Fatalf("authz.Runtime.Start() error = %v", err)
	}
	t.Cleanup(func() { _ = authorizationRuntime.Close(ctx) })
	authorization, err := authorizationRuntime.Adapter()
	if err != nil {
		t.Fatal(err)
	}
	administration := access.NewAdministration(authorization, projectPool)

	createUser := func(name string) uuid.UUID {
		t.Helper()
		accountID := uuid.NewString()
		var user db.UserRecord
		if err := projectPool.Lock(ctx, func(ctx context.Context) error {
			var err error
			user, err = directory.ResolveIdentity(ctx, claims.Identity{
				Issuer: "https://app.example.test", Provider: "oidc", AccountID: accountID,
				Email: accountID + "@example.test", EmailVerified: true, DisplayName: name,
			})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.DeletePrincipalGrants(ctx, authz.User(user.ID))
			_ = projectPool.DeleteUser(ctx, user.ID)
		})
		return user.ID
	}
	userID := createUser("Operator")
	member := authz.User(userID)
	actor := authz.User(createUser("Administrator"))

	environmentID := uuid.New()
	now := time.Now().UTC()
	if _, err := projectPool.CreateEnvironment(ctx, db.EnvironmentRecord{
		ID: environmentID, Name: "Owner retention", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = projectPool.DeleteEnvironment(ctx, environmentID) })

	t.Run("a selected item never widens the parent environment", func(t *testing.T) {
		target := authz.ResourceTarget{Parent: db.ParentRef{Kind: "fixture.parent", ID: uuid.New()}, ItemID: "selected-id"}
		if err := authorization.ChangeEnvironmentGrant(ctx, member, "", authz.RelationAdmin, environmentID, nil, []authz.ResourceTarget{target}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.ChangeEnvironmentGrant(ctx, member, authz.RelationAdmin, "", environmentID, []authz.ResourceTarget{target}, nil)
		})
		authorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, integrationBrowserUser(member).AllowsBrowserPrincipal, projectPool.ActiveAPIToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		environments, err := environment.NewEnvironmentService(projectPool, authorizer, authorization, projectPool)
		if err != nil {
			t.Fatal(err)
		}
		credential := member
		credential.CredentialID = uuid.New()
		grants := []db.CredentialGrant{{EnvironmentID: environmentID, Parent: &target.Parent, ItemID: &target.ItemID, Role: string(authz.RelationViewer)}}
		if err := projectPool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive, ID: credential.CredentialID, UserID: member.ID, Name: "scoped", CreatedAt: now, Grants: grants}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = projectPool.DeleteAPIToken(ctx, credential.CredentialID) })
		if err := projectPool.RegisterTestParent(ctx, target.Parent, environmentID, "example"); err != nil {
			t.Fatal(err)
		}
		subjects := []authz.Principal{member, credential}
		for _, subject := range subjects {
			choices, err := environments.List(ctx, subject, "", 100, 0)
			if err != nil || len(choices.Items) != 1 || choices.Items[0].ID != environmentID || choices.Items[0].Role != "" {
				t.Fatalf("selected item ancestor missing from navigation or widened to an environment role: %+v, %v", choices, err)
			}
			if value, err := environments.Get(ctx, subject, environmentID); err != nil || value.Role != "" {
				t.Fatalf("selected item ancestor = %+v, %v; want visible without an environment role", value, err)
			}
		}
		if err := projectPool.DetachTestParent(ctx, target.Parent); err != nil {
			t.Fatal(err)
		}
		for _, subject := range subjects {
			if err := authorizer.Authorize(ctx, subject, authz.RelationViewer, authz.Item(environmentID, target)); err != nil {
				t.Fatal(err)
			}
			if err := authorizer.Authorize(ctx, subject, authz.RelationViewer, authz.Environment(environmentID)); !errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("environment authorization: %v", err)
			}
			// A policy tuple alone cannot prove a live parent.
			if choices, err := environments.List(ctx, subject, "", 100, 0); err != nil || len(choices.Items) != 0 {
				t.Fatalf("unverified ancestor in environment choices: %+v, %v", choices, err)
			}
			if _, err := environments.Get(ctx, subject, environmentID); !errors.Is(err, authz.ErrNotFound) {
				t.Fatalf("unverified ancestor visible: %v", err)
			}
		}
	})
	if err := authorization.EnsureGlobalAdministrator(ctx, actor); err != nil {
		t.Fatalf("EnsureGlobalAdministrator() error = %v", err)
	}
	authorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, integrationBrowserUser(actor).AllowsBrowserPrincipal, projectPool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	credentials := &lifecycleTestCredentials{sessions: projectPool}
	newService := func(credentials *lifecycleTestCredentials) *identity.UserService {
		t.Helper()
		service, err := identity.NewUserService(credentials.sessions, credentials, authorizer, administration, credentials, providers, credentials.sessions)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	service := newService(credentials)

	if err := authorization.ChangeEnvironmentGrant(ctx, member, "", authz.RelationOwner, environmentID, nil, nil); err != nil {
		t.Fatalf("EnsureEnvironmentGrant(first owner) error = %v", err)
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, member, "", authz.RelationOwner, uuid.New(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Disable(ctx, actor, userID); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("Disable(last owner) error = %v, want authz.ErrLastOwner", err)
	}
	if current, err := projectPool.UserByID(ctx, userID); err != nil || current.Status != "active" {
		t.Fatalf("last-owner rejection changed user status: %+v, %v", current, err)
	}

	if err := authorization.ChangeEnvironmentGrant(ctx, actor, "", authz.RelationOwner, environmentID, nil, nil); err != nil {
		t.Fatalf("EnsureEnvironmentGrant(second owner) error = %v", err)
	}
	groupID := uuid.New()
	if err := authorization.ReplaceGroupMembers(ctx, groupID, map[authz.Principal]bool{member: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.ReplaceGroupMembers(ctx, groupID, nil)
	})

	t.Run("cleanup excludes a competing lifecycle request", func(t *testing.T) {
		peer := projectPool
		if engine == connection.PostgreSQL {
			peer = dbtest.Open(t, databaseURL, 4)
		}
		secondCredentials := &lifecycleTestCredentials{sessions: peer}
		secondService := newService(secondCredentials)
		nativeID := uuid.NewString()
		sessionHash := sha256.Sum256([]byte(nativeID))
		now := time.Now().UTC()
		if err := projectPool.CreateSession(ctx, db.SessionRecord{
			UserID: userID, DexSessionID: nativeID, CSRFSecret: make([]byte, 32),
			ExpiresAt:       now.Add(time.Hour),
			BrowserFlowHash: sessionHash[:],
		}); err != nil {
			t.Fatal(err)
		}
		checked, called := false, false
		secondCredentials.before = func() { called = true }
		credentials.before = func() {
			checked = true
			// A competing request must wait until the first finishes revoking sessions.
			wait, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			defer cancel()
			if _, err := secondService.Enable(wait, actor, userID); !errors.Is(err, context.DeadlineExceeded) || called {
				t.Fatal("competing enable escaped the database lifecycle lock", err)
			}
			if current, err := peer.UserByID(ctx, userID); err != nil || current.Status != "disabled" {
				t.Fatal("competing enable changed the disabled projection", err)
			}
		}
		defer func() { credentials.before = nil }()
		if _, err := service.Disable(t.Context(), actor, userID); err != nil || !checked {
			t.Fatal("disable did not complete browser cleanup", err)
		}
		if memberships, err := authorization.ReadEnvironmentGrants(ctx, environmentID, member); err != nil || len(memberships) != 1 {
			t.Fatalf("disabled user memberships = %+v, %v, want retained direct grant", memberships, err)
		}
		if members, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(members) != 1 || members[0] != member {
			t.Fatal("disabling a user changed group membership", err)
		}
		if _, err := secondService.Enable(ctx, actor, userID); err != nil || !called {
			t.Fatal("re-enable did not complete browser cleanup", err)
		}
		if current, err := peer.UserByID(ctx, userID); err != nil || current.Status != "active" {
			t.Fatalf("user after re-enable = %q, %v", current.Status, err)
		}
		if memberships, err := authorization.ReadEnvironmentGrants(ctx, environmentID, member); err != nil || len(memberships) != 1 {
			t.Fatalf("enabled user memberships = %+v, %v, want retained direct grant", memberships, err)
		}
		if members, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(members) != 1 || members[0] != member {
			t.Fatal("re-enabling a user changed group membership", err)
		}
		if _, _, err := peer.SessionBinding(ctx, nativeID, nil); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatal("re-enable revived the old session")
		}
	})

	t.Run("enable restores retained exact resource grants", func(t *testing.T) {
		target := authz.ResourceTarget{Parent: db.ParentRef{Kind: "fixture.parent", ID: uuid.New()}, ItemID: "opaque-id"}
		if err := authorization.ChangeEnvironmentGrant(ctx, member, "", authz.RelationViewer, environmentID, nil, []authz.ResourceTarget{target}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.ChangeEnvironmentGrant(ctx, member, authz.RelationViewer, "", environmentID, []authz.ResourceTarget{target}, nil)
		})
		now := time.Now().UTC()
		if _, err := projectPool.SetUserStatus(ctx, userID, "disabled", &now); err != nil {
			t.Fatal(err)
		}
		cleanupCalled := false
		credentials.before = func() { cleanupCalled = true }
		defer func() { credentials.before = nil }()
		_, err := service.Enable(ctx, actor, userID)
		if err != nil || !cleanupCalled {
			t.Fatal("retained exact resource grants prevented enable")
		}
		if current, err := projectPool.UserByID(ctx, userID); err != nil || current.Status != "active" {
			t.Fatal("enable did not restore the user with retained scoped access")
		}
		grants, err := authorization.ReadEnvironmentGrants(ctx, environmentID, member)
		if err != nil || !slices.Contains(grants, authz.Relationship{Principal: member, Relation: authz.RelationViewer, Resource: authz.Item(environmentID, target)}) {
			t.Fatalf("exact viewer grant was lost on re-enable: %v", err)
		}
	})

	if err := service.Delete(ctx, actor, userID); err != nil {
		t.Fatal(err)
	}
	if members, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(members) != 0 {
		t.Fatalf("group membership after deleting its member = %+v, %v, want empty", members, err)
	}
}

// External identities need no local password. Revoke their browser bindings in
// the real database. The native Dex path is covered in users_integration_test.go.
type lifecycleTestCredentials struct {
	identity.PasswordManager
	sessions *db.Pool
	before   func()
}

func (c *lifecycleTestCredentials) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	if c.before != nil {
		c.before()
	}
	return c.sessions.DeleteUserSessions(ctx, user.ID)
}

func (c *lifecycleTestCredentials) DeleteUserCredentials(ctx context.Context, user db.UserRecord) error {
	return c.RevokeBrowserSessions(ctx, user)
}
