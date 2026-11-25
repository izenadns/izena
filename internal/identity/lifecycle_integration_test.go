//go:build integration

package identity_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"

	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/identity"
)

type scopeDiscoveryActor authz.Principal

func (actor scopeDiscoveryActor) AllowsBrowserPrincipal(_ context.Context, principal authz.Principal) bool {
	return authz.Principal(actor) == principal
}

func TestUserLifecycleUsesDatabaseAndOpenFGA(t *testing.T) {
	ctx := context.Background()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	projectPool, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("db.NewPool() error = %v", err)
	}
	if err := projectPool.Start(ctx); err != nil {
		t.Fatalf("projectPool.Start() error = %v", err)
	}
	t.Cleanup(func() { _ = projectPool.Close(ctx) })
	if err := projectPool.Migrate(ctx); err != nil {
		t.Fatalf("project migrations error = %v", err)
	}

	providers := []identity.Provider{{ID: "corporate", Kind: "oidc"}}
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

	credentials := &lifecycleTestCredentials{sessions: projectPool}
	newService := func(credentials *lifecycleTestCredentials) *identity.UserService {
		t.Helper()
		service, err := identity.NewUserService(projectPool, credentials, integrationSystemAuthorizer{}, administration, credentials, providers, projectPool)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	service := newService(credentials)
	actor := authz.User(uuid.New())

	firstUser := uuid.New()
	secondUser := uuid.New()
	firstPrincipal := authz.User(firstUser)
	secondPrincipal := authz.User(secondUser)
	for _, user := range []db.UserRecord{
		{IdentityProvider: "corporate", IdentityProviderKind: "oidc", ID: firstUser, Email: firstUser.String() + "@example.test", NormalizedEmail: firstUser.String() + "@example.test", DisplayName: "First owner", Status: "active"},
		{IdentityProvider: "corporate", IdentityProviderKind: "oidc", ID: secondUser, Email: secondUser.String() + "@example.test", NormalizedEmail: secondUser.String() + "@example.test", DisplayName: "Second owner", Status: "active"},
	} {
		if _, err := projectPool.CreateUser(ctx, user); err != nil {
			t.Fatalf("CreateUser(%s) error = %v", user.ID, err)
		}
	}
	t.Run("selected-zone access discovers an environment without widening its role", func(t *testing.T) {
		environmentID := uuid.New()
		now := time.Now().UTC()
		if _, err := projectPool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Scoped discovery", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		serverID := uuid.New()
		target := authz.ZoneTarget{ServerID: serverID, ZoneID: "selected.example."}
		if _, err := projectPool.CreateServer(ctx, db.ServerRecord{
			ID: serverID, EnvironmentID: environmentID, Name: "Primary", ProviderID: "powerdns-authoritative", TargetKey: "fixture", Settings: map[string]string{"base_url": "https://dns.example.test", "server_id": "localhost"},
			EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := authorization.ChangeEnvironmentGrant(ctx, firstPrincipal, "", authz.RelationAdmin, environmentID, nil, []authz.ZoneTarget{target}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.ChangeEnvironmentGrant(ctx, firstPrincipal, authz.RelationAdmin, "", environmentID, []authz.ZoneTarget{target}, nil)
			_ = projectPool.DeleteServer(ctx, environmentID, serverID)
			_ = projectPool.DeleteEnvironment(ctx, environmentID)
		})
		authorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, scopeDiscoveryActor(firstPrincipal).AllowsBrowserPrincipal, projectPool.ActiveAPIToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		environments, err := environment.NewEnvironmentService(projectPool, authorizer, authorization, projectPool)
		if err != nil {
			t.Fatal(err)
		}
		choices, err := environments.List(ctx, firstPrincipal, "", 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, choice := range choices.Items {
			if choice.ID == environmentID {
				found = true
				if choice.Role != "" {
					t.Fatalf("scoped-only choice has environment role %q", choice.Role)
				}
			}
		}
		if !found {
			t.Fatal("selected-zone environment missing from navigation choices")
		}
		if err := authorizer.Authorize(ctx, firstPrincipal, authz.RelationViewer, authz.Environment(environmentID)); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("scoped discovery widened environment authorization: %v", err)
		}
		credential := firstPrincipal
		credential.CredentialID = uuid.New()
		grants := []db.CredentialGrant{{EnvironmentID: environmentID, ServerID: &serverID, ZoneID: &target.ZoneID, Role: string(authz.RelationViewer)}}
		tokenID := credential.CredentialID
		if err := projectPool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive, ID: tokenID, UserID: firstPrincipal.ID, Name: "scoped", CreatedAt: time.Now(), Grants: grants}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = projectPool.DeleteAPIToken(ctx, tokenID) })
		if value, err := environments.Get(ctx, credential, environmentID); err != nil || value.Role != "" {
			t.Fatalf("credential ancestor = %+v, %v; want visible without environment role", value, err)
		}
		if err := projectPool.DeleteServer(ctx, environmentID, serverID); err != nil {
			t.Fatal(err)
		}
		choices, err = environments.List(ctx, credential, "", 100, 0)
		if err != nil || len(choices.Items) != 0 {
			t.Fatalf("detached zone credential still discovers environments: %+v, %v", choices, err)
		}
		if _, err := environments.Get(ctx, credential, environmentID); !errors.Is(err, authz.ErrNotFound) {
			t.Fatalf("detached zone credential ancestor error = %v, want not found", err)
		}
	})
	environmentID := uuid.New()
	now := time.Now().UTC()
	if _, err := projectPool.CreateEnvironment(ctx, db.EnvironmentRecord{
		ID: environmentID, Name: "Owner retention", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.DeletePrincipalGrants(ctx, firstPrincipal)
		_ = authorization.DeletePrincipalGrants(ctx, secondPrincipal)
		_ = projectPool.DeleteUser(ctx, firstUser)
		_ = projectPool.DeleteUser(ctx, secondUser)
		_ = projectPool.DeleteEnvironment(ctx, environmentID)
	})

	// Lifecycle retention checks also require an active global administrator.
	if err := authorization.EnsureGlobalAdministrator(ctx, secondPrincipal); err != nil {
		t.Fatalf("EnsureGlobalAdministrator() error = %v", err)
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, firstPrincipal, "", authz.RelationOwner, environmentID, nil, nil); err != nil {
		t.Fatalf("EnsureEnvironmentGrant(first owner) error = %v", err)
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, firstPrincipal, "", authz.RelationOwner, uuid.New(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Disable(ctx, actor, firstUser); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("Disable(last owner) error = %v, want authz.ErrLastOwner", err)
	}
	if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "active" {
		t.Fatalf("last-owner rejection changed user status: %+v, %v", current, err)
	}

	if err := authorization.ChangeEnvironmentGrant(ctx, secondPrincipal, "", authz.RelationOwner, environmentID, nil, nil); err != nil {
		t.Fatalf("EnsureEnvironmentGrant(second owner) error = %v", err)
	}
	groupID := uuid.New()
	groupMembers := []authz.Principal{firstPrincipal}
	if err := administration.ReplaceGroupMembers(ctx, groupID, map[authz.Principal]bool{firstPrincipal: true}, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = administration.ReplaceGroupMembers(ctx, groupID, nil, false)
	})
	if _, err := service.Disable(ctx, actor, firstUser); err != nil {
		t.Fatalf("Disable(first owner) error = %v", err)
	}
	if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "disabled" {
		t.Fatalf("disabled user state = %+v, %v", current, err)
	}
	if memberships, err := authorization.ReadEnvironmentGrants(ctx, environmentID, firstPrincipal); err != nil || len(memberships) != 1 {
		t.Fatalf("disabled user memberships = %+v, %v; disable must retain direct tuples", memberships, err)
	}
	if members, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(members) != 1 || members[0] != firstPrincipal {
		t.Fatalf("group membership after disabling its member = %+v, %v; want %+v", members, err, groupMembers)
	}
	if _, err := service.Enable(ctx, actor, firstUser); err != nil {
		t.Fatalf("Enable() error = %v", err)
	}
	if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "active" {
		t.Fatalf("enabled user state = %+v, %v", current, err)
	}
	if memberships, err := authorization.ReadEnvironmentGrants(ctx, environmentID, firstPrincipal); err != nil || len(memberships) != 1 {
		t.Fatalf("enabled user memberships = %+v, %v; enable must retain the original tuples", memberships, err)
	}

	t.Run("cleanup excludes a competing lifecycle request", func(t *testing.T) {
		secondCredentials := &lifecycleTestCredentials{sessions: projectPool}
		secondService := newService(secondCredentials)
		nativeID := uuid.NewString()
		sessionHash := sha256.Sum256([]byte(nativeID))
		now := time.Now().UTC()
		if err := projectPool.CreateSession(ctx, db.SessionRecord{
			UserID: firstUser, DexSessionID: nativeID, CSRFSecret: []byte(uuid.NewString()),
			ExpiresAt:       now.Add(time.Hour),
			BrowserFlowHash: sessionHash[:],
		}); err != nil {
			t.Fatal(err)
		}
		entered, release := make(chan struct{}), make(chan struct{}, 1)
		finished := make(chan error, 1)
		defer close(release)
		credentials.before = func(lockContext context.Context) error {
			close(entered)
			select {
			case <-release:
			case <-lockContext.Done():
				return lockContext.Err()
			}
			return nil
		}
		go func() {
			_, err := service.Disable(t.Context(), actor, firstUser)
			finished <- err
		}()
		select {
		case <-entered:
		case err := <-finished:
			t.Fatalf("disable exited before reaching cleanup: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("disable never reached cleanup")
		}
		waitContext, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		defer cancel()
		called := false
		secondCredentials.before = func(context.Context) error { called = true; return nil }
		_, err = secondService.Enable(waitContext, actor, firstUser)
		if !errors.Is(err, context.DeadlineExceeded) || called {
			t.Fatal("competing enable escaped the database lifecycle lock")
		}
		if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "disabled" {
			t.Fatal("competing enable changed the disabled projection")
		}
		// Release via a value rather than closing here, so the deferred close
		// also releases cleanup on an earlier fatal assertion.
		release <- struct{}{}
		select {
		case err := <-finished:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("disable did not finish after cleanup was released")
		}
		credentials.before = nil
		if _, err := secondService.Enable(ctx, actor, firstUser); err != nil {
			t.Fatal(err)
		}
		if _, _, err := projectPool.SessionBinding(ctx, nativeID, nil); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatal("re-enable revived the old session")
		}
	})

	t.Run("enable restores retained exact-zone grants", func(t *testing.T) {
		target := authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "opaque-zone-id"}
		if err := authorization.ChangeEnvironmentGrant(ctx, firstPrincipal, "", authz.RelationViewer, environmentID, nil, []authz.ZoneTarget{target}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.ChangeEnvironmentGrant(ctx, firstPrincipal, authz.RelationViewer, "", environmentID, []authz.ZoneTarget{target}, nil)
		})
		now := time.Now().UTC()
		if _, err := projectPool.SetUserStatus(ctx, firstUser, "disabled", &now); err != nil {
			t.Fatal(err)
		}
		cleanupCalled := false
		credentials.before = func(context.Context) error { cleanupCalled = true; return nil }
		defer func() { credentials.before = nil }()
		_, err := service.Enable(ctx, actor, firstUser)
		if err != nil || !cleanupCalled {
			t.Fatal("retained exact-zone grants prevented enable")
		}
		if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "active" {
			t.Fatal("enable did not restore the user with retained scoped access")
		}
	})
	t.Run("failed deletion stays inactive until cleanup is retried", func(t *testing.T) {
		tokenID := uuid.New()
		if err := projectPool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive,
			ID: tokenID, UserID: firstUser, Name: "Active before deletion", CreatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := projectPool.ActiveAPIToken(ctx, tokenID, false); err != nil {
			t.Fatal(err)
		}
		failure := errors.New("credential cleanup unavailable")
		credentials.before = func(context.Context) error { return failure }
		defer func() { credentials.before = nil }()
		if err := service.Delete(ctx, actor, firstUser); !errors.Is(err, failure) {
			t.Fatal("deletion hid a failed cleanup")
		}
		if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != db.IdentityStatusDeleting {
			t.Fatalf("failed deletion state = %q, %v", current.Status, err)
		}
		if token, err := projectPool.APITokenByID(ctx, tokenID); err != nil || token.DisabledAt != nil {
			t.Fatalf("pending deletion changed the credential's disabled timestamp: %v, %v", token.DisabledAt, err)
		}
		if _, err := projectPool.ActiveAPIToken(ctx, tokenID, false); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("credential of a deleting user = %v; want not found", err)
		}
		if _, err := service.Enable(ctx, actor, firstUser); !errors.Is(err, identity.ErrUserDeleting) {
			t.Fatal("a user with deletion in progress could be re-enabled")
		}
		credentials.before = nil
		if err := service.Delete(ctx, actor, firstUser); err != nil {
			t.Fatal(err)
		}
		if _, err := projectPool.UserByID(ctx, firstUser); !errors.Is(err, db.ErrUserNotFound) {
			t.Fatal("retried deletion left the user present")
		}
		if _, err := projectPool.APITokenByID(ctx, tokenID); !errors.Is(err, db.ErrAPITokenNotFound) {
			t.Fatalf("deleted user's credential = %v; want not found", err)
		}
		if members, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(members) != 0 {
			t.Fatalf("group membership after deleting its member = %+v, %v; want empty", members, err)
		}
	})

}

// This test uses external identities; local password behavior is covered with Dex
// in users_integration_test.go. Session revocation still uses the real database.
type lifecycleTestCredentials struct {
	identity.PasswordManager
	sessions *db.Pool
	before   func(context.Context) error
}

func (c *lifecycleTestCredentials) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	id := user.ID
	if c.before != nil {
		if err := c.before(ctx); err != nil {
			return err
		}
	}
	return c.sessions.DeleteUserSessions(ctx, id)
}

func (c *lifecycleTestCredentials) DeleteUserCredentials(ctx context.Context, user db.UserRecord) error {
	return c.RevokeBrowserSessions(ctx, user)
}
