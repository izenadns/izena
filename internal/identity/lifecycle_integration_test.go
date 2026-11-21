//go:build integration

package identity_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
)

func TestUserLifecycleUsesPostgreSQLAndOpenFGA(t *testing.T) {
	ctx := context.Background()
	databaseURL := integrationDatabaseURL(t)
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
	if err := migrations.NewRunnerWithTimeout(projectPool, 20*time.Second).Run(ctx); err != nil {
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

	locker, err := locking.NewPostgresLocker(projectPool)
	if err != nil {
		t.Fatalf("NewPostgresLocker() error = %v", err)
	}
	credentials := &lifecycleTestCredentials{sessions: projectPool}
	newService := func(locker locking.Locker, credentials *lifecycleTestCredentials) *identity.UserService {
		t.Helper()
		service, err := identity.NewUserService(projectPool, credentials, integrationSystemAuthorizer{}, authorization, credentials, providers, locker)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	service := newService(locker, credentials)
	actor := authz.User(uuid.NewString())

	firstUser := uuid.New()
	secondUser := uuid.New()
	firstPrincipal := authz.User(firstUser.String())
	secondPrincipal := authz.User(secondUser.String())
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
		target := authz.ZoneTarget{ServerID: serverID.String(), ZoneID: "selected.example."}
		if _, err := projectPool.CreateServer(ctx, db.ServerRecord{
			ID: serverID, EnvironmentID: environmentID, Name: "Primary", ProviderID: "powerdns-authoritative", TargetKey: "fixture", Settings: map[string]string{"base_url": "https://dns.example.test", "server_id": "localhost"},
			EncryptedSecrets: map[string]db.ServerSecret{"api_key": {Version: 1, Nonce: []byte{1}, Ciphertext: []byte{1}}}, CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if err := authorization.EnsureEnvironmentGrant(ctx, firstPrincipal, authz.RelationAdmin, environmentID.String(), []authz.ZoneTarget{target}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.DeleteEnvironmentGrant(ctx, firstPrincipal, authz.RelationAdmin, environmentID.String(), []authz.ZoneTarget{target})
			_ = projectPool.DeleteServer(ctx, environmentID, serverID)
			_ = projectPool.DeleteEnvironment(ctx, environmentID)
		})
		authorizer, err := authz.NewRequestAuthorizer(authorization, directory, projectPool.ActiveAPIToken, nil)
		if err != nil {
			t.Fatal(err)
		}
		environments, err := environment.NewEnvironmentService(projectPool, authorizer, authorization, locker)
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
		if err := authorizer.Authorize(ctx, firstPrincipal, authz.PermissionViewEnvironment, authz.Environment(environmentID.String())); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("scoped discovery widened environment authorization: %v", err)
		}
		credential := firstPrincipal
		credential.CredentialID = uuid.NewString()
		grants, err := json.Marshal([]authz.CredentialGrant{{EnvironmentID: environmentID.String(), ServerID: target.ServerID, ZoneID: target.ZoneID, Role: authz.RelationViewer}})
		if err != nil {
			t.Fatal(err)
		}
		tokenID := uuid.MustParse(credential.CredentialID)
		if _, err := projectPool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive, ID: tokenID, UserID: uuid.MustParse(firstPrincipal.ID), Name: "scoped", CreatedAt: time.Now(), Grants: grants}); err != nil {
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
	environmentUUID := uuid.New()
	environmentID := environmentUUID.String()
	now := time.Now().UTC()
	if _, err := projectPool.CreateEnvironment(ctx, db.EnvironmentRecord{
		ID: environmentUUID, Name: "Owner retention", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.Delete(ctx, firstPrincipal, authz.RelationOwner, authz.Environment(environmentID))
		_ = authorization.Delete(ctx, secondPrincipal, authz.RelationOwner, authz.Environment(environmentID))
		_ = authorization.Delete(ctx, secondPrincipal, authz.RelationAdmin, authz.System("global"))
		_ = projectPool.DeleteUser(ctx, firstUser)
		_ = projectPool.DeleteUser(ctx, secondUser)
		_ = projectPool.DeleteEnvironment(ctx, environmentUUID)
	})

	// Lifecycle retention checks also require an active global administrator.
	if err := authorization.EnsureGlobalAdministrator(ctx, secondPrincipal); err != nil {
		t.Fatalf("EnsureGlobalAdministrator() error = %v", err)
	}
	if err := authorization.Ensure(ctx, firstPrincipal, authz.RelationOwner, authz.Environment(environmentID)); err != nil {
		t.Fatalf("Ensure(first owner) error = %v", err)
	}
	if _, err := service.Disable(ctx, actor, firstUser); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatalf("Disable(last owner) error = %v, want authz.ErrLastOwner", err)
	}
	if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "active" {
		t.Fatalf("last-owner rejection changed user status: %+v, %v", current, err)
	}

	if err := authorization.Ensure(ctx, secondPrincipal, authz.RelationOwner, authz.Environment(environmentID)); err != nil {
		t.Fatalf("Ensure(second owner) error = %v", err)
	}
	groupID := uuid.NewString()
	groupMembers := []authz.Principal{firstPrincipal}
	if err := authorization.ReplaceGroupMembers(ctx, groupID, map[authz.Principal]bool{firstPrincipal: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = authorization.ReplaceGroupMembers(ctx, groupID, nil)
	})
	if _, err := service.Disable(ctx, actor, firstUser); err != nil {
		t.Fatalf("Disable(first owner) error = %v", err)
	}
	if current, err := projectPool.UserByID(ctx, firstUser); err != nil || current.Status != "disabled" {
		t.Fatalf("disabled user state = %+v, %v", current, err)
	}
	if memberships, err := authorization.ReadPrincipalEnvironmentGrants(ctx, firstPrincipal, environmentID); err != nil || len(memberships) != 1 {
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
	if memberships, err := authorization.ReadPrincipalEnvironmentGrants(ctx, firstPrincipal, environmentID); err != nil || len(memberships) != 1 {
		t.Fatalf("enabled user memberships = %+v, %v; enable must retain the original tuples", memberships, err)
	}

	t.Run("cleanup excludes a competing lifecycle request", func(t *testing.T) {
		secondLocker, err := locking.NewPostgresLocker(projectPool)
		if err != nil {
			t.Fatal(err)
		}
		secondCredentials := &lifecycleTestCredentials{sessions: projectPool}
		secondService := newService(secondLocker, secondCredentials)
		sessionHash := sha256.Sum256([]byte(uuid.NewString()))
		now := time.Now().UTC()
		generation, err := projectPool.EnsureBrowserFlow(ctx, sessionHash[:], now)
		if err != nil {
			t.Fatal(err)
		}
		if err := projectPool.CreateSessionForBrowserFlow(ctx, db.SessionRecord{
			UserID: firstUser, TokenHash: sessionHash[:], CSRFSecret: []byte(uuid.NewString()),
			ExpiresAt:       now.Add(time.Hour),
			BrowserFlowHash: sessionHash[:],
		}, generation); err != nil {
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
			t.Fatal("competing enable escaped the PostgreSQL lifecycle lock")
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
		if _, _, err := projectPool.SessionByTokenHash(ctx, sessionHash[:]); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatal("re-enable revived the old session")
		}
	})

	t.Run("enable restores retained exact-zone grants", func(t *testing.T) {
		target := authz.ZoneTarget{ServerID: uuid.NewString(), ZoneID: "opaque-zone-id"}
		if err := authorization.EnsureEnvironmentGrant(ctx, firstPrincipal, authz.RelationViewer, environmentID, []authz.ZoneTarget{target}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.DeleteEnvironmentGrant(ctx, firstPrincipal, authz.RelationViewer, environmentID, []authz.ZoneTarget{target})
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
		if _, err := projectPool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive,
			ID: tokenID, UserID: firstUser, Name: "Active before deletion", CreatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := projectPool.ActiveAPIToken(ctx, tokenID); err != nil {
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
		if _, err := projectPool.ActiveAPIToken(ctx, tokenID); !errors.Is(err, db.ErrAPITokenNotFound) {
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
// in users_integration_test.go. Session revocation still uses real PostgreSQL.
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
