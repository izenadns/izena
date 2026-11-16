//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type interruptedTokenDelete struct {
	*db.Pool
	err error
}

func (r interruptedTokenDelete) DeleteAPIToken(context.Context, uuid.UUID) error {
	return r.err
}

type interruptedMachineRevocation struct {
	serviceaccount.CredentialAuthority
	err error
}

func (r interruptedMachineRevocation) RevokeMachineCredential(context.Context, uuid.UUID) error {
	return r.err
}

func TestPersonalCredentialsUseRealDexOpenFGAAndPostgres(t *testing.T) {
	ctx := t.Context()
	dsn := mainIntegrationDatabaseURL(t)
	pool, err := db.NewPool(dsn, config.DatabaseConfig{MaxConns: 4, MinConns: 1, StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := migrations.NewRunnerWithTimeout(pool, 20*time.Second).Run(ctx); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory(pool, []identity.Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	authorizationRuntime, err := authz.NewRuntime(pool, dsn, 20*time.Second, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := authorizationRuntime.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authorizationRuntime.Close(context.Background()) })
	authorization, err := authorizationRuntime.Adapter()
	if err != nil {
		t.Fatal(err)
	}
	storage, err := dex.NewStorage(dsn, 20*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	authentication, err := dex.NewRuntime(storage, pool, "https://izena.example.test", nil, config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	if err := authentication.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authentication.Close(context.Background()) })
	passwords, err := dex.NewPasswordAdapter(storage, 12, 72)
	if err != nil {
		t.Fatal(err)
	}
	ownerID, adminID, environmentID := uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{ownerID, adminID} {
		binding := identity.LocalIdentity{UserID: id.String(), Email: id.String() + "@example.test"}
		if err := passwords.Create(ctx, binding, []byte(rand.Text())); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = passwords.Delete(context.Background(), binding) })
		if _, err := pool.CreateUser(ctx, db.UserRecord{
			IdentityProvider: "local", IdentityProviderKind: "local", ID: id,
			Email: binding.Email, NormalizedEmail: binding.Email,
			DisplayName: "Credential owner", Status: "active",
		}); err != nil {
			t.Fatal(err)
		}
	}
	owner, admin := authz.User(ownerID.String()), authz.User(adminID.String())
	if err := authorization.EnsureGlobalAdministrator(ctx, admin); err != nil {
		t.Fatal(err)
	}
	environmentCreatedAt := time.Now().UTC()
	if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Personal credential fixture", CreatedAt: environmentCreatedAt, UpdatedAt: environmentCreatedAt}); err != nil {
		t.Fatal(err)
	}
	resource := authz.Environment(environmentID.String())
	if err := authorization.Ensure(ctx, owner, authz.RelationOperator, resource); err != nil {
		t.Fatal(err)
	}
	locker, err := locking.NewPostgresLocker(pool)
	if err != nil {
		t.Fatal(err)
	}
	personal, err := serviceaccount.NewPersonalTokenService(pool, pool, authorization, authentication, locker)
	if err != nil {
		t.Fatal(err)
	}
	created, err := personal.Create(ctx, owner, "personal fixture", []authz.CredentialGrant{{EnvironmentID: environmentID.String(), Role: authz.RelationViewer}})
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := serviceaccount.NewBearerAuthenticator(pool, authentication)
	if err != nil {
		t.Fatal(err)
	}

	authenticate := func(raw string) (authz.Principal, error) {
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1", nil)
		request.Header.Set("Authorization", "Bearer "+raw)
		_, principal, err := bearer.AuthenticateRequest(request)
		return principal, err
	}
	// Restoring credential metadata must preserve its disabled state while
	// the corresponding Dex credential remains valid.
	disabled, err := personal.SetStatus(ctx, owner, created.Record.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.DeleteAPIToken(ctx, created.Record.ID); err != nil {
		t.Fatal(err)
	}
	restored, err := pool.CreateAPIToken(ctx, disabled.Record)
	if err != nil || restored.DisabledAt == nil || !restored.DisabledAt.Equal(*disabled.Record.DisabledAt) {
		t.Fatalf("restored disabled credential = %+v, %v", restored, err)
	}
	if _, err := authenticate(string(created.Credential.AccessToken.Bytes())); !errors.Is(err, serviceaccount.ErrBearerAuthentication) {
		t.Fatal("restored disabled credential was accepted", err)
	}
	if _, err := personal.SetStatus(ctx, owner, created.Record.ID, true); err != nil {
		t.Fatal(err)
	}
	principal, err := authenticate(string(created.Credential.AccessToken.Bytes()))
	if err != nil || principal.ID != owner.ID || principal.CredentialID != created.Record.ID.String() {
		t.Fatal("real Dex proof did not resolve its owner and credential ceiling")
	}
	requestAuthorizer, err := authz.NewRequestAuthorizer(authorization, directory, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := requestAuthorizer.Authorize(ctx, principal, authz.PermissionViewEnvironment, resource); err != nil {
		t.Fatal(err)
	}
	if err := requestAuthorizer.Authorize(ctx, principal, authz.PermissionManageEnvironment, resource); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("credential escaped its viewer ceiling")
	}
	if err := authorization.Delete(ctx, owner, authz.RelationOperator, resource); err != nil {
		t.Fatal(err)
	}
	if err := requestAuthorizer.Authorize(ctx, principal, authz.PermissionViewEnvironment, resource); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("credential retained a revoked owner's grant")
	}
	if err := authorization.Ensure(ctx, owner, authz.RelationOperator, resource); err != nil {
		t.Fatal(err)
	}
	credentialRevoker, err := identity.NewCredentialRevoker(pool, authentication)
	if err != nil {
		t.Fatal(err)
	}
	userService, err := identity.NewUserService(pool, passwords, requestAuthorizer, authorization, credentialRevoker, []identity.Provider{{ID: "local", Kind: "local"}}, locker)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("global administration requires a usable machine credential", func(t *testing.T) {
		machineID := uuid.New()
		machine := authz.ServiceAccount(machineID.String())
		now := time.Now().UTC()
		if _, err := pool.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: machineID, Name: "Integration machine " + machineID.String(), Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.Ensure(ctx, admin, authz.RelationAdmin, authz.System("global"))
			_ = authorization.Delete(ctx, machine, authz.RelationAdmin, authz.System("global"))
			_ = pool.DeleteGlobalServiceAccount(ctx, machineID)
		})
		if err := authorization.EnsureGlobalAdministrator(ctx, machine); err != nil {
			t.Fatal(err)
		}
		if err := authorization.DeleteGlobalAdministrator(ctx, admin); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("handoff to a machine without credentials = %v; want last admin denial", err)
		}
		globalTokens, err := serviceaccount.NewGlobalTokenService(pool, pool, requestAuthorizer, locker, authentication, authorization)
		if err != nil {
			t.Fatal(err)
		}
		issue := func(actor authz.Principal, name string) serviceaccount.APITokenCreation {
			t.Helper()
			issued, err := globalTokens.Create(ctx, actor, machineID, name)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = authentication.RevokeMachineCredential(ctx, issued.Metadata.ID) })
			return issued
		}
		interrupted := issue(admin, "Interrupted deletion")
		failure := errors.New("token metadata deletion interrupted")
		withFailure, err := serviceaccount.NewGlobalTokenService(pool, interruptedTokenDelete{Pool: pool, err: failure}, requestAuthorizer, locker, authentication, authorization)
		if err != nil {
			t.Fatal(err)
		}
		if err := withFailure.Delete(ctx, admin, machineID, interrupted.Metadata.ID); !errors.Is(err, failure) {
			t.Fatalf("interrupted delete = %v", err)
		}
		if _, err := globalTokens.SetStatus(ctx, admin, machineID, interrupted.Metadata.ID, true); !errors.Is(err, serviceaccount.ErrTokenLifecycleConflict) {
			t.Fatalf("re-enable after permanent revocation = %v", err)
		}
		if err := authorization.DeleteGlobalAdministrator(ctx, admin); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("revoked credential counted as an enabled administrator: %v", err)
		}
		if err := globalTokens.Delete(ctx, admin, machineID, interrupted.Metadata.ID); err != nil {
			t.Fatal(err)
		}

		first := issue(admin, "First credential")
		if err := authorization.DeleteGlobalAdministrator(ctx, admin); err != nil {
			t.Fatal(err)
		}
		principal, err := authenticate(string(first.Credential.AccessToken.Bytes()))
		if err != nil || principal.Identity() != machine || principal.CredentialID != first.Metadata.ID.String() {
			t.Fatalf("machine administrator authentication = %v, %v", principal, err)
		}
		if _, err := globalTokens.SetStatus(ctx, principal, machineID, first.Metadata.ID, false); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("disable last credential = %v; want last admin denial", err)
		}
		if err := globalTokens.Delete(ctx, principal, machineID, first.Metadata.ID); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("delete last credential = %v; want last admin denial", err)
		}
		second := issue(principal, "Replacement credential")
		replacement, err := authenticate(string(second.Credential.AccessToken.Bytes()))
		if err != nil {
			t.Fatalf("replacement credential rejected: %v", err)
		}
		if _, err := globalTokens.SetStatus(ctx, replacement, machineID, first.Metadata.ID, false); err != nil {
			t.Fatal(err)
		}
		if _, err := requestAuthorizer.Admit(ctx, principal); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("authorization after credential disable = %v, want forbidden", err)
		}
		if _, err := requestAuthorizer.Admit(ctx, replacement); err != nil {
			t.Fatalf("replacement principal lost authorization: %v", err)
		}
		if err := authorization.EnsureGlobalAdministrator(ctx, admin); err != nil {
			t.Fatal(err)
		}
		if err := authorization.Ensure(ctx, machine, authz.RelationOwner, resource); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = authorization.Delete(ctx, machine, authz.RelationOwner, resource) })
		if _, err := globalTokens.SetStatus(ctx, admin, machineID, second.Metadata.ID, false); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("disable last environment owner credential = %v; want last owner denial", err)
		}
		if err := globalTokens.Delete(ctx, admin, machineID, second.Metadata.ID); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("delete last environment owner credential = %v; want last owner denial", err)
		}
	})
	t.Run("disabled administrator cannot re-enable itself through a stale principal", func(t *testing.T) {
		if err := authorization.EnsureGlobalAdministrator(ctx, owner); err != nil {
			t.Fatal(err)
		}
		if _, err := userService.Disable(ctx, owner, adminID); err != nil {
			t.Fatal(err)
		}
		if retained, err := authorization.Check(ctx, admin, authz.RelationAdmin, authz.System("global")); err != nil || !retained {
			t.Fatalf("disabled administrator relationship = %t, %v; want retained tuple", retained, err)
		}
		if _, err := userService.Enable(ctx, admin, adminID); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("disabled administrator self-enable = %v, want forbidden", err)
		}
		if _, err := userService.Enable(ctx, owner, adminID); err != nil {
			t.Fatal(err)
		}
		if err := authorization.DeleteGlobalAdministrator(ctx, owner); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("disabled service-account administrator cannot re-enable itself", func(t *testing.T) {
		accounts, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, locker, authorization, authentication)
		if err != nil {
			t.Fatal(err)
		}
		account, err := accounts.Create(ctx, admin, "Disabled administrator "+uuid.NewString(), "")
		if err != nil {
			t.Fatal(err)
		}
		actor := authz.ServiceAccount(account.ID.String())
		if err := authorization.EnsureGlobalAdministrator(ctx, actor); err != nil {
			t.Fatal(err)
		}
		if _, err := accounts.SetStatus(ctx, admin, account.ID, false); err != nil {
			t.Fatal(err)
		}
		if retained, err := authorization.Check(ctx, actor, authz.RelationAdmin, authz.System("global")); err != nil || !retained {
			t.Fatalf("disabled service-account relationship = %t, %v; want retained tuple", retained, err)
		}
		if _, err := accounts.SetStatus(ctx, actor, account.ID, true); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("disabled service-account self-enable = %v, want forbidden", err)
		}
		if err := accounts.Delete(ctx, admin, account.ID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("machine deletion is terminal and resumes credential cleanup", func(t *testing.T) {
		accounts, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, locker, authorization, authentication)
		if err != nil {
			t.Fatal(err)
		}
		account, err := accounts.Create(ctx, admin, "Terminal deletion "+uuid.NewString(), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = accounts.Delete(context.Background(), admin, account.ID) })
		tokens, err := serviceaccount.NewGlobalTokenService(pool, pool, requestAuthorizer, locker, authentication, authorization)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"cleanup first", "cleanup second"} {
			if _, err := tokens.Create(ctx, admin, account.ID, name); err != nil {
				t.Fatal(err)
			}
		}
		readCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := locker.Lock(readCtx, func(readCtx context.Context) error {
			if _, err := accounts.Get(readCtx, admin, account.ID); err != nil {
				return err
			}
			_, err := tokens.List(readCtx, admin, account.ID)
			return err
		}); err != nil {
			t.Fatalf("directory reads blocked behind a mutation lock: %v", err)
		}
		failure := errors.New("credential authority unavailable")
		interrupted, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, locker, authorization, interruptedMachineRevocation{authentication, failure})
		if err != nil {
			t.Fatal(err)
		}
		if err := interrupted.Delete(ctx, admin, account.ID); !errors.Is(err, failure) {
			t.Fatalf("Delete() = %v, want authority failure", err)
		}
		if current, err := accounts.Get(ctx, admin, account.ID); err != nil || current.Status != db.IdentityStatusDeleting {
			t.Fatalf("directory deletion state = %q, %v", current.Status, err)
		}
		pending, err := tokens.List(ctx, admin, account.ID)
		if err != nil || len(pending) != 2 {
			t.Fatalf("credentials retained for retry = %v, %v", pending, err)
		}
		for _, token := range pending {
			if token.DisabledAt != nil {
				t.Fatal("account deletion changed the credential's disabled timestamp")
			}
			if _, err := pool.ActiveAPIToken(ctx, token.ID); !errors.Is(err, db.ErrAPITokenNotFound) {
				t.Fatalf("credential of a deleting account = %v; want not found", err)
			}
			if _, err := tokens.SetStatus(ctx, admin, account.ID, token.ID, true); !errors.Is(err, serviceaccount.ErrTokenLifecycleConflict) {
				t.Fatalf("credential enable during account deletion = %v, want conflict", err)
			}
		}
		if _, err := accounts.SetStatus(ctx, admin, account.ID, true); !errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
			t.Fatalf("enable during deletion = %v, want conflict", err)
		}
		if _, err := pool.SetGlobalServiceAccountStatus(ctx, account.ID, "active", nil); err == nil {
			t.Fatal("database allowed permanent deletion to be reversed")
		}
		if _, err := tokens.Create(ctx, admin, account.ID, "revive"); !errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
			t.Fatalf("credential issuance during deletion = %v, want conflict", err)
		}
		if err := accounts.Delete(ctx, admin, account.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.GlobalServiceAccountByID(ctx, account.ID); !errors.Is(err, db.ErrServiceAccountNotFound) {
			t.Fatal("retry retained the deleted machine identity")
		}
		if rows, err := pool.ListAPITokensByServiceAccount(ctx, account.ID); err != nil || len(rows) != 0 {
			t.Fatalf("retry retained credential references: %d, %v", len(rows), err)
		}
	})
	t.Run("external session is revoked before its binding can be cleaned up", func(t *testing.T) {
		id := uuid.New()
		now := time.Now().UTC()
		connector := "corporate"
		email := id.String() + "@example.test"
		if _, err := pool.CreateExternalIdentityReservation(ctx, db.UserRecord{
			ID: id, IdentityProviderKind: "oidc", Email: email, NormalizedEmail: email,
			DisplayName: "External user", Status: "active",
		}, []string{connector}); err != nil {
			t.Fatal(err)
		}
		projected, err := directory.ResolveIdentity(ctx, claims.Identity{
			Issuer: authentication.IssuerURL(), ConnectorID: connector, ProviderKind: "oidc", Subject: uuid.NewString(),
			UpstreamID: id.String(), Email: email, EmailVerified: true, DisplayName: "External user",
		})
		if err != nil || projected.ID != id {
			t.Fatalf("resolve external identity: %v", err)
		}
		t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), id) })
		flowHash := sha256.Sum256([]byte(uuid.NewString()))
		generation, err := pool.EnsureBrowserFlow(ctx, flowHash[:], now)
		if err != nil {
			t.Fatal(err)
		}
		tokenHash := sha256.Sum256([]byte(uuid.NewString()))
		csrf := sha256.Sum256([]byte(uuid.NewString()))
		nativeID := uuid.NewString()
		if err := pool.CreateSessionForBrowserFlow(ctx, db.SessionRecord{
			TokenHash: tokenHash[:], UserID: id, CSRFSecret: csrf[:],
			ExpiresAt: now.Add(time.Hour), DexSessionID: nativeID,
			BrowserFlowHash: flowHash[:],
		}, generation); err != nil {
			t.Fatal(err)
		}
		unavailable := errors.New("native authority unavailable")
		native := &personalRevocationAuthority{
			Runtime:  authentication,
			key:      claims.UpstreamKey(authentication.IssuerURL(), connector, id.String()),
			sessions: []string{nativeID, "native-only"}, err: unavailable,
		}
		credentialRevoker, err := identity.NewCredentialRevoker(pool, native)
		if err != nil {
			t.Fatal(err)
		}
		externalUsers, err := identity.NewUserService(pool, passwords, requestAuthorizer, authorization,
			credentialRevoker,
			[]identity.Provider{{ID: "local", Kind: "local"}, {ID: "corporate", Kind: "oidc"}},
			locker)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := externalUsers.Disable(ctx, admin, id); !errors.Is(err, unavailable) {
			t.Fatalf("Disable() = %v, want native revocation failure", err)
		}
		if current, err := pool.UserByID(ctx, id); err != nil || current.Status != "disabled" {
			t.Fatalf("failed cleanup user status = %q, %v; want disabled", current.Status, err)
		}
		if len(native.sessions) != 2 {
			t.Fatal("failed revocation changed native sessions")
		}
		native.err = nil
		if _, err := externalUsers.Disable(ctx, admin, id); err != nil {
			t.Fatal(err)
		}
		if len(native.sessions) != 0 {
			t.Fatal("external native sessions survived user disable")
		}
		if _, err := externalUsers.Enable(ctx, admin, id); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pool.SessionByTokenHash(ctx, tokenHash[:]); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatalf("previous browser binding = %v, want revoked", err)
		}
		if err := externalUsers.Delete(ctx, admin, id); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.UserByID(ctx, id); !errors.Is(err, db.ErrUserNotFound) {
			t.Fatalf("deleted external user = %v, want not found", err)
		}
	})
	if _, err := userService.Disable(ctx, admin, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := authentication.MachineTokenID(ctx, string(created.Credential.AccessToken.Bytes())); err != nil {
		t.Fatal("disabling the owner removed the credential from Dex")
	}
	if _, err := authenticate(string(created.Credential.AccessToken.Bytes())); err == nil {
		t.Fatal("disabled owner's personal credential was accepted")
	}
	if _, err := userService.Enable(ctx, admin, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticate(string(created.Credential.AccessToken.Bytes())); err == nil {
		t.Fatal("re-enabling the owner automatically enabled a disabled credential")
	}
	if _, err := personal.SetStatus(ctx, owner, created.Record.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticate(string(created.Credential.AccessToken.Bytes())); err != nil {
		t.Fatal("re-enabled personal credential was rejected")
	}
	if err := userService.Delete(ctx, owner, adminID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("a non-administrator deleted a user", err)
	}
	if err := userService.Delete(ctx, admin, adminID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("administrator could delete their own user", err)
	}
	if _, err := userService.Disable(ctx, admin, adminID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("administrator could disable their own user", err)
	}
	if err := authorization.Ensure(ctx, owner, authz.RelationOwner, resource); err != nil {
		t.Fatal(err)
	}
	if err := userService.Delete(ctx, admin, ownerID); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatal("the last environment owner could be deleted", err)
	}
	if err := authorization.Ensure(ctx, admin, authz.RelationOwner, resource); err != nil {
		t.Fatal(err)
	}
	if err := userService.Delete(ctx, admin, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.UserByID(ctx, ownerID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatal("deleted user remains in the directory", err)
	}
	if _, err := authentication.MachineTokenID(ctx, string(created.Credential.AccessToken.Bytes())); err == nil {
		t.Fatal("deleted user's Dex credential is still valid")
	}
	if tokens, err := pool.ListAPITokensByUser(ctx, ownerID); err != nil || len(tokens) != 0 {
		t.Fatal("deleted user's personal tokens remain", err)
	}

	if memberships, err := authorization.ReadPrincipalEnvironmentGrants(ctx, owner, resource.ID); err != nil || len(memberships) != 0 {
		t.Fatal("deleted user's memberships remain", err)
	}
}

type personalRevocationAuthority struct {
	*dex.Runtime
	key      [sha256.Size]byte
	sessions []string
	err      error
}

func (a *personalRevocationAuthority) RevokeIdentitySessions(_ context.Context, key [sha256.Size]byte) error {
	if a.err != nil {
		return a.err
	}
	if key == a.key {
		a.sessions = nil
	}
	return nil
}
