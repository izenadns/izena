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
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type interruptedTokenDelete struct {
	*db.Pool
	err error
}

func (r interruptedTokenDelete) DeleteAPIToken(context.Context, uuid.UUID) error {
	return r.err
}

type interruptedGrantDeletion struct {
	identity.UserRelationships
	failure error
}

func (g interruptedGrantDeletion) DeletePrincipalGrants(ctx context.Context, principal authz.Principal) error {
	if err := g.UserRelationships.DeletePrincipalGrants(ctx, principal); err != nil {
		return err
	}
	return g.failure
}

type interruptedMachineRevocation struct {
	serviceaccount.CredentialAuthority
	failure error
	calls   int
}

func (a *interruptedMachineRevocation) RevokeMachineCredential(ctx context.Context, id uuid.UUID) error {
	a.calls++
	if a.calls == 2 {
		return a.failure
	}
	return a.CredentialAuthority.RevokeMachineCredential(ctx, id)
}

type inProcessBrowserTransport struct{ http.Handler }

func (transport inProcessBrowserTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response := httptest.NewRecorder()
	transport.ServeHTTP(response, request)
	result := response.Result()
	result.Request = request
	return result, nil
}

func TestPersonalCredentialsUseRealDexAndOpenFGA(t *testing.T) {
	dsn := db.TestDatabaseURL(t)
	ctx := t.Context()
	pool := dbtest.Open(t, dsn, 4)
	providers := []string{"local", "oidc"}
	directory, err := identity.NewDirectory(pool, providers)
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
	administration := access.NewAdministration(authorization, pool)
	const issuerOrigin = "https://app.example.test"
	masterKey, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	authentication, err := dex.NewRuntime(dsn, 20*time.Second, pool, issuerOrigin, masterKey, config.IdentityProvidersConfig{}, config.SessionConfig{
		IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour, LoginStateTimeout: 10 * time.Minute, PasswordMinLength: 12, PasswordMaxLength: 72,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := authentication.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = authentication.Close(context.Background()) })
	ownerID, adminID, environmentID := uuid.New(), uuid.New(), uuid.New()
	passwords := map[uuid.UUID]string{ownerID: rand.Text(), adminID: rand.Text()}
	for id, password := range passwords {
		binding := identity.LocalIdentity{UserID: id, Email: id.String() + "@example.test"}
		if err := authentication.Create(ctx, binding, []byte(password)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup := context.WithoutCancel(ctx)
			if err := authorization.DeletePrincipalGrants(cleanup, authz.User(id)); err != nil {
				t.Errorf("clean up user grants: %v", err)
			}
			if err := pool.DeleteUser(cleanup, id); err != nil && !errors.Is(err, db.ErrUserNotFound) {
				t.Errorf("clean up user: %v", err)
			}
			_ = authentication.Delete(cleanup, binding)
		})
		if _, err := pool.CreateUser(ctx, db.UserRecord{
			IdentityProvider: "local", ID: id,
			Email: binding.Email, NormalizedEmail: binding.Email,
			DisplayName: "Credential owner", Status: "active",
		}); err != nil {
			t.Fatal(err)
		}
	}
	owner, admin := authz.User(ownerID), authz.User(adminID)
	if err := authorization.EnsureGlobalAdministrator(ctx, admin); err != nil {
		t.Fatal(err)
	}
	environmentCreatedAt := time.Now().UTC()
	if _, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: environmentID, Name: "Personal credential fixture", CreatedAt: environmentCreatedAt, UpdatedAt: environmentCreatedAt}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.WithoutCancel(ctx), environmentID) })
	resource := authz.Environment(environmentID)
	if err := authorization.ChangeEnvironmentGrant(ctx, owner, "", authz.RelationAdmin, resource.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewService(pool, directory, authentication, session.Config{
		AdmissionLocker: pool, LoginStateTimeout: time.Minute, CookieName: session.BrowserCookieName(issuerOrigin),
	})
	if err != nil {
		t.Fatal(err)
	}
	mutationLocker := browserMutationLocker{locker: pool, sessions: sessions}
	personal, err := serviceaccount.NewPersonalTokenService(pool, authorization, authentication, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	app := newHTTPServer(&config.Config{PublicURL: issuerOrigin}, ctx, httpDependencies{Authentication: authentication.Handler(), Sessions: sessions, PersonalTokens: personal})
	login := func(t *testing.T, id uuid.UUID) (context.Context, integrationBrowser) {
		t.Helper()
		browser := newIntegrationBrowser(t, issuerOrigin)
		browser.client.Transport = inProcessBrowserTransport{app.Handler}
		browser.login(id.String()+"@example.test", passwords[id])
		for _, cookie := range browser.client.Jar.Cookies(browser.origin) {
			if cookie.Name != sessions.CookieName() {
				continue
			}
			verified, err := sessions.Current(ctx, cookie.Value, "")
			if err != nil {
				t.Fatal(err)
			}
			return session.WithBrowserSession(ctx, verified), browser
		}
		t.Fatal("login did not bind the browser session")
		return ctx, browser
	}
	ownerCtx, ownerBrowser := login(t, ownerID)
	adminCtx, _ := login(t, adminID)
	ownerSession, _ := session.BrowserSessionFromContext(ownerCtx)
	grant := api.PersonalTokenGrant{EnvironmentId: environmentID, Role: api.PersonalTokenGrantRole(authz.RelationViewer)}
	created := decodeResponse[api.PersonalTokenCreation](t, ownerBrowser.request(
		http.MethodPost, "/api/v1/users/me/tokens", api.CreatePersonalTokenJSONRequestBody{
			Name: "personal fixture", Grants: []api.PersonalTokenGrant{grant},
		}, ownerSession.CSRFToken, http.StatusCreated))
	if created.Token == nil || created.UserId != ownerID || len(created.Grants) != 1 || created.Grants[0] != grant {
		t.Fatal("credential creation did not return the access token and its requested scope")
	}
	listed := decodeResponse[[]api.PersonalToken](t, ownerBrowser.request(http.MethodGet, "/api/v1/users/me/tokens", nil, "", http.StatusOK))
	if len(listed) != 1 || listed[0].Id != created.Id || listed[0].UserId != ownerID || len(listed[0].Grants) != 1 || listed[0].Grants[0] != grant {
		t.Fatal("the persisted credential scope did not round-trip through the list endpoint")
	}
	tokenID, raw := created.Id, *created.Token
	requestAuthorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, allowsBrowserPrincipal, pool.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := serviceaccount.NewBearerAuthenticator(requestAuthorizer, authentication)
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
	disabled, err := personal.SetStatus(ownerCtx, tokenID, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.DeleteAPIToken(ctx, tokenID); err != nil {
		t.Fatal(err)
	}
	if err := pool.CreateAPIToken(ctx, disabled); err != nil {
		t.Fatal(err)
	}
	restored, err := pool.APITokenByID(ctx, disabled.ID)
	if err != nil || restored.DisabledAt == nil || !restored.DisabledAt.Equal(*disabled.DisabledAt) {
		t.Fatalf("restored disabled credential = %+v, %v", restored, err)
	}
	if _, err := authenticate(raw); !errors.Is(err, serviceaccount.ErrBearerAuthentication) {
		t.Fatal("restored disabled credential was accepted", err)
	}
	if _, err := personal.SetStatus(ownerCtx, tokenID, true); err != nil {
		t.Fatal(err)
	}
	principal, err := authenticate(raw)
	if err != nil || principal.ID != owner.ID || principal.CredentialID != tokenID {
		t.Fatal("real Dex proof did not resolve its owner and credential ID")
	}
	if err := requestAuthorizer.Authorize(ctx, principal, authz.RelationViewer, resource); err != nil {
		t.Fatal(err)
	}
	if err := mutationLocker.Lock(ownerCtx, func(checked context.Context) error {
		return requestAuthorizer.Authorize(checked, owner, authz.RelationAdmin, resource)
	}); err != nil {
		t.Fatal("the credential owner must be able to administer the environment directly", err)
	}
	if err := requestAuthorizer.Authorize(ctx, principal, authz.RelationAdmin, resource); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("credential escaped its viewer ceiling")
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, owner, authz.RelationAdmin, "", resource.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := requestAuthorizer.Authorize(ctx, principal, authz.RelationViewer, resource); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("credential retained a revoked owner's grant")
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, owner, "", authz.RelationAdmin, resource.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	credentialRevoker, err := identity.NewCredentialRevoker(pool, authentication)
	if err != nil {
		t.Fatal(err)
	}
	userService, err := identity.NewUserService(pool, authentication, requestAuthorizer, administration, credentialRevoker, providers, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	accounts, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, mutationLocker, administration, authentication)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("global administration requires a usable machine credential", func(t *testing.T) {
		machineID := uuid.New()
		machine := authz.ServiceAccount(machineID)
		now := time.Now().UTC()
		if _, err := pool.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: machineID, Name: "Integration machine " + machineID.String(), Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.EnsureGlobalAdministrator(ctx, admin)
			_ = authorization.DeleteGlobalAdministrator(ctx, machine)
			_ = pool.DeleteGlobalServiceAccount(ctx, machineID)
		})
		if err := authorization.EnsureGlobalAdministrator(ctx, machine); err != nil {
			t.Fatal(err)
		}
		if err := authorization.DeleteGlobalAdministrator(ctx, admin); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("handoff to a machine without credentials = %v; want last admin denial", err)
		}
		issue := func(ctx context.Context, actor authz.Principal, name string) serviceaccount.APITokenCreation {
			t.Helper()
			issued, err := accounts.CreateToken(ctx, actor, machineID, name)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = authentication.RevokeMachineCredential(ctx, issued.Metadata.ID) })
			return issued
		}
		interrupted := issue(adminCtx, admin, "Interrupted deletion")
		failure := errors.New("token metadata deletion interrupted")
		withFailure, err := serviceaccount.NewGlobalService(pool, interruptedTokenDelete{Pool: pool, err: failure}, requestAuthorizer, mutationLocker, administration, authentication)
		if err != nil {
			t.Fatal(err)
		}
		if err := withFailure.DeleteToken(adminCtx, admin, machineID, interrupted.Metadata.ID); !errors.Is(err, failure) {
			t.Fatalf("interrupted delete = %v", err)
		}
		if _, err := accounts.SetTokenStatus(adminCtx, admin, machineID, interrupted.Metadata.ID, true); !errors.Is(err, serviceaccount.ErrTokenLifecycleConflict) {
			t.Fatalf("re-enable after permanent revocation = %v", err)
		}
		if err := authorization.DeleteGlobalAdministrator(ctx, admin); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("revoked credential counted as an enabled administrator: %v", err)
		}
		if err := accounts.DeleteToken(adminCtx, admin, machineID, interrupted.Metadata.ID); err != nil {
			t.Fatal(err)
		}

		external, err := userService.CreateWithProvider(adminCtx, admin, uuid.NewString()+"@example.test", "External backup", "oidc", nil)
		if err != nil {
			t.Fatal(err)
		}
		externalPrincipal := authz.User(external.ID)
		t.Cleanup(func() {
			_ = authorization.DeletePrincipalGrants(ctx, externalPrincipal)
			_ = pool.DeleteUser(ctx, external.ID)
		})
		if err := authorization.GrantInitialAccess(ctx, environmentID, []authz.Principal{externalPrincipal}); err != nil {
			t.Fatal(err)
		}

		first := issue(adminCtx, admin, "First credential")
		if err := authorization.DeleteGlobalAdministrator(ctx, admin); err != nil {
			t.Fatal(err)
		}
		principal, err := authenticate(string(first.Credential.AccessToken.Bytes()))
		if err != nil || principal.Identity() != machine || principal.CredentialID != first.Metadata.ID {
			t.Fatalf("machine administrator authentication = %v, %v", principal, err)
		}
		if _, err := accounts.SetTokenStatus(ctx, principal, machineID, first.Metadata.ID, false); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("disable last credential = %v; want last admin denial", err)
		}
		if err := accounts.DeleteToken(ctx, principal, machineID, first.Metadata.ID); !errors.Is(err, authz.ErrLastGlobalAdmin) {
			t.Fatalf("delete last credential = %v; want last admin denial", err)
		}
		second := issue(ctx, principal, "Replacement credential")
		replacement, err := authenticate(string(second.Credential.AccessToken.Bytes()))
		if err != nil {
			t.Fatalf("replacement credential rejected: %v", err)
		}
		if _, err := accounts.SetTokenStatus(ctx, replacement, machineID, first.Metadata.ID, false); err != nil {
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
		if err := authorization.ChangeEnvironmentGrant(ctx, machine, "", authz.RelationOwner, resource.EnvironmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = authorization.ChangeEnvironmentGrant(ctx, machine, authz.RelationOwner, "", resource.EnvironmentID, nil, nil)
		})
		if _, err := accounts.SetTokenStatus(adminCtx, admin, machineID, second.Metadata.ID, false); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("disable last environment owner credential = %v; want last owner denial", err)
		}
		if err := accounts.DeleteToken(adminCtx, admin, machineID, second.Metadata.ID); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("delete last environment owner credential = %v; want last owner denial", err)
		}
		if err := accounts.Delete(adminCtx, admin, machineID); !errors.Is(err, authz.ErrLastOwner) {
			t.Fatalf("delete last environment owner account = %v; want last owner denial", err)
		}

		if err := authorization.DeleteGlobalAdministrator(ctx, admin); err != nil {
			t.Fatal(err)
		}
		if err := pool.Lock(ctx, func(ctx context.Context) error {
			bound, err := directory.ResolveIdentity(ctx, claims.Identity{
				Issuer: issuerOrigin, Provider: "oidc", AccountID: uuid.NewString(),
				Email: external.Email, EmailVerified: true, DisplayName: external.DisplayName,
			})
			if err == nil && bound.ID != external.ID {
				return errors.New("verified sign-in did not bind the precreated user")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := accounts.SetTokenStatus(ctx, replacement, machineID, second.Metadata.ID, false); err != nil {
			t.Fatalf("bound backup should retain both grants: %v", err)
		}
	})
	t.Run("disabled administrator cannot use its queued browser proof", func(t *testing.T) {
		if err := authorization.EnsureGlobalAdministrator(ctx, owner); err != nil {
			t.Fatal(err)
		}
		if _, err := userService.Disable(ownerCtx, owner, adminID); err != nil {
			t.Fatal(err)
		}
		if role, err := authorization.ResourceRole(ctx, admin, authz.System(), authz.RelationAdmin); err != nil || role != authz.RelationAdmin {
			t.Fatalf("disabled administrator role = %q, %v; want retained admin", role, err)
		}
		if _, err := userService.Enable(adminCtx, admin, adminID); !errors.Is(err, session.ErrSessionExpired) {
			t.Fatalf("disabled administrator self-enable = %v, want expired session", err)
		}
		if _, err := userService.Enable(ownerCtx, owner, adminID); err != nil {
			t.Fatal(err)
		}
		adminCtx, _ = login(t, adminID)
		if err := authorization.DeleteGlobalAdministrator(ctx, owner); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("disabled service-account administrator cannot re-enable itself", func(t *testing.T) {
		account, err := accounts.Create(adminCtx, admin, "Disabled administrator "+uuid.NewString(), "")
		if err != nil {
			t.Fatal(err)
		}
		actor := authz.ServiceAccount(account.ID)
		if err := authorization.EnsureGlobalAdministrator(ctx, actor); err != nil {
			t.Fatal(err)
		}
		issued, err := accounts.CreateToken(adminCtx, admin, account.ID, "Queued machine credential")
		if err != nil {
			t.Fatal(err)
		}
		queued, err := authenticate(string(issued.Credential.AccessToken.Bytes()))
		if err != nil || queued.Identity() != actor || queued.CredentialID != issued.Metadata.ID {
			t.Fatalf("authenticate queued machine request: %v", err)
		}
		if _, err := accounts.SetStatus(adminCtx, admin, account.ID, false); err != nil {
			t.Fatal(err)
		}
		if role, err := authorization.ResourceRole(ctx, actor, authz.System(), authz.RelationAdmin); err != nil || role != authz.RelationAdmin {
			t.Fatalf("disabled service-account role = %q, %v; want retained admin", role, err)
		}
		if _, err := accounts.SetStatus(ctx, queued, account.ID, true); !errors.Is(err, authz.ErrForbidden) {
			t.Fatalf("disabled service-account self-enable = %v, want forbidden", err)
		}
		if err := accounts.Delete(adminCtx, admin, account.ID); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("machine deletion is terminal and resumes credential cleanup", func(t *testing.T) {
		account, err := accounts.Create(adminCtx, admin, "Terminal deletion "+uuid.NewString(), "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = accounts.Delete(context.WithoutCancel(adminCtx), admin, account.ID) })
		for _, name := range []string{"cleanup first", "cleanup second"} {
			if _, err := accounts.CreateToken(adminCtx, admin, account.ID, name); err != nil {
				t.Fatal(err)
			}
		}
		readRequest := httptest.NewRequestWithContext(adminCtx, http.MethodGet, "/api/v1/service-accounts/"+account.ID.String(), nil)
		readCtx := matchedTestRequest(t, readRequest).Context()
		lockCtx, cancel := context.WithTimeout(readCtx, time.Second)
		defer cancel()
		if err := pool.Lock(lockCtx, func(readCtx context.Context) error {
			if _, err := accounts.Get(readCtx, admin, account.ID); err != nil {
				return err
			}
			_, err := accounts.ListTokens(readCtx, admin, account.ID)
			return err
		}); err != nil {
			t.Fatalf("directory reads blocked behind a mutation lock: %v", err)
		}
		failure := errors.New("credential authority unavailable")
		interrupted, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, mutationLocker, administration, &interruptedMachineRevocation{CredentialAuthority: authentication, failure: failure})
		if err != nil {
			t.Fatal(err)
		}
		if err := interrupted.Delete(adminCtx, admin, account.ID); !errors.Is(err, failure) {
			t.Fatalf("Delete() = %v, want authority failure", err)
		}
		if current, err := accounts.Get(readCtx, admin, account.ID); err != nil || current.Status != db.IdentityStatusDeleting {
			t.Fatalf("directory deletion state = %q, %v", current.Status, err)
		}
		pending, err := accounts.ListTokens(readCtx, admin, account.ID)
		if err != nil || len(pending) != 2 {
			t.Fatalf("credentials retained for retry = %v, %v", pending, err)
		}
		live := 0
		for _, token := range pending {
			if ok, err := authentication.MachineCredentialExists(ctx, token.ID); err != nil {
				t.Fatal(err)
			} else if ok {
				live++
			}
			if token.DisabledAt != nil {
				t.Fatal("account deletion changed the credential's disabled timestamp")
			}
			if _, err := pool.ActiveAPIToken(ctx, token.ID, false); !errors.Is(err, db.ErrAPITokenNotFound) {
				t.Fatalf("credential of a deleting account = %v; want not found", err)
			}
			if _, err := accounts.SetTokenStatus(adminCtx, admin, account.ID, token.ID, true); !errors.Is(err, serviceaccount.ErrTokenLifecycleConflict) {
				t.Fatalf("credential enable during account deletion = %v, want conflict", err)
			}
		}
		if live != 1 {
			t.Fatalf("expected one native client awaiting cleanup, got %d", live)
		}
		if _, err := accounts.SetStatus(adminCtx, admin, account.ID, true); !errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
			t.Fatalf("enable during deletion = %v, want conflict", err)
		}
		if _, err := pool.SetGlobalServiceAccountStatus(ctx, account.ID, "active", nil); !errors.Is(err, db.ErrServiceAccountNotFound) {
			t.Fatal("database accepted reversal of terminal deletion", err)
		}
		if _, err := accounts.CreateToken(adminCtx, admin, account.ID, "revive"); !errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict) {
			t.Fatalf("credential issuance during deletion = %v, want conflict", err)
		}
		if err := accounts.Delete(adminCtx, admin, account.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.GlobalServiceAccountByID(ctx, account.ID); !errors.Is(err, db.ErrServiceAccountNotFound) {
			t.Fatal("retry retained the deleted machine identity")
		}
		if rows, err := pool.ListAPITokensByServiceAccount(ctx, account.ID); err != nil || len(rows) != 0 {
			t.Fatalf("retry retained credential references: %d, %v", len(rows), err)
		}
		for _, token := range pending {
			if ok, err := authentication.MachineCredentialExists(ctx, token.ID); err != nil || ok {
				t.Fatal("retry retained a Dex client", err)
			}
		}
	})
	t.Run("external session is revoked before its binding can be cleaned up", func(t *testing.T) {
		id := uuid.New()
		now := time.Now().UTC()
		connector := "oidc"
		email := id.String() + "@example.test"
		if _, err := pool.CreateExternalIdentityReservation(ctx, db.UserRecord{
			ID: id, IdentityProvider: "oidc", Email: email, NormalizedEmail: email,
			DisplayName: "External user", Status: "active",
		}); err != nil {
			t.Fatal(err)
		}
		projected, err := directory.ResolveIdentity(ctx, claims.Identity{
			Issuer: issuerOrigin, Provider: connector,
			AccountID: id.String(), Email: email, EmailVerified: true, DisplayName: "External user",
		})
		if err != nil || projected.ID != id {
			t.Fatalf("resolve external identity: %v", err)
		}
		t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), id) })
		flowHash := sha256.Sum256([]byte(uuid.NewString()))
		csrf := sha256.Sum256([]byte(uuid.NewString()))
		nativeID := uuid.NewString()
		if err := pool.CreateSession(ctx, db.SessionRecord{
			UserID: id, CSRFSecret: csrf[:],
			ExpiresAt: now.Add(time.Hour), DexSessionID: nativeID,
			BrowserFlowHash: flowHash[:],
		}); err != nil {
			t.Fatal(err)
		}
		unavailable := errors.New("native authority unavailable")
		native := &personalRevocationAuthority{
			Runtime:  authentication,
			key:      claims.UpstreamKey(issuerOrigin, connector, id.String()),
			sessions: []string{nativeID, "native-only"}, err: unavailable,
		}
		credentialRevoker, err := identity.NewCredentialRevoker(pool, native)
		if err != nil {
			t.Fatal(err)
		}
		externalUsers, err := identity.NewUserService(pool, authentication, requestAuthorizer, administration,
			credentialRevoker,
			[]string{"local", "oidc"},
			mutationLocker)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := externalUsers.Disable(adminCtx, admin, id); !errors.Is(err, unavailable) {
			t.Fatalf("Disable() = %v, want native revocation failure", err)
		}
		if current, err := pool.UserByID(ctx, id); err != nil || current.Status != "disabled" {
			t.Fatalf("failed cleanup user status = %q, %v; want disabled", current.Status, err)
		}
		if len(native.sessions) != 2 {
			t.Fatal("failed revocation changed native sessions")
		}
		native.err = nil
		if _, err := externalUsers.Disable(adminCtx, admin, id); err != nil {
			t.Fatal(err)
		}
		if len(native.sessions) != 0 {
			t.Fatal("external native sessions survived user disable")
		}
		if _, err := externalUsers.Enable(adminCtx, admin, id); err != nil {
			t.Fatal(err)
		}
		if _, _, err := pool.SessionBinding(ctx, nativeID, nil); !errors.Is(err, db.ErrSessionNotFound) {
			t.Fatalf("previous browser binding = %v, want revoked", err)
		}
		if err := externalUsers.Delete(adminCtx, admin, id); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.UserByID(ctx, id); !errors.Is(err, db.ErrUserNotFound) {
			t.Fatalf("deleted external user = %v, want not found", err)
		}
	})
	if _, err := userService.Disable(adminCtx, admin, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := authentication.MachineTokenID(ctx, raw); err != nil {
		t.Fatal("disabling the owner removed the credential from Dex")
	}
	if _, err := authenticate(raw); err == nil {
		t.Fatal("disabled owner's personal credential was accepted")
	}
	if _, err := userService.Enable(adminCtx, admin, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticate(raw); err == nil {
		t.Fatal("re-enabling the owner automatically enabled a disabled credential")
	}
	if _, err := personal.SetStatus(ownerCtx, tokenID, true); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatalf("mutation reusing expired browser proof = %v, want expired session", err)
	}
	ownerCtx, _ = login(t, ownerID)
	if _, err := personal.SetStatus(ownerCtx, tokenID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticate(raw); err != nil {
		t.Fatal("re-enabled personal credential was rejected")
	}
	if err := userService.Delete(ownerCtx, owner, adminID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("a non-administrator deleted a user", err)
	}
	if err := userService.Delete(adminCtx, admin, adminID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("administrator could delete their own user", err)
	}
	if _, err := userService.Disable(adminCtx, admin, adminID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatal("administrator could disable their own user", err)
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, owner, "", authz.RelationOwner, resource.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := userService.Delete(adminCtx, admin, ownerID); !errors.Is(err, authz.ErrLastOwner) {
		t.Fatal("the last environment owner could be deleted", err)
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, admin, "", authz.RelationOwner, resource.EnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	groupID := uuid.New()
	if err := authorization.ReplaceGroupMembers(ctx, groupID, map[authz.Principal]bool{owner: true}); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("lost grant deletion response")
	interrupted, err := identity.NewUserService(pool, authentication, requestAuthorizer,
		interruptedGrantDeletion{administration, failure}, credentialRevoker, providers, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	if err := interrupted.Delete(adminCtx, admin, ownerID); !errors.Is(err, failure) {
		t.Fatal("grant deletion failure was hidden", err)
	}
	if memberships, err := authorization.ReadEnvironmentGrants(ctx, resource.EnvironmentID, owner); err != nil || len(memberships) != 0 {
		t.Fatal("grant deletion did not remove the membership", err)
	}
	if memberships, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(memberships) != 0 {
		t.Fatal("grant deletion did not remove the group membership", err)
	}
	if _, err := userService.Enable(adminCtx, admin, ownerID); !errors.Is(err, identity.ErrUserDeleting) {
		t.Fatal("interrupted deletion could be reversed", err)
	}
	if _, err := authenticate(raw); err == nil {
		t.Fatal("deleting user's token remained usable")
	}
	if id, err := authentication.MachineTokenID(ctx, raw); err != nil || id != tokenID {
		t.Fatal("native cleanup preceded confirmed grant deletion", err)
	}
	// Retry past the confirmed grant deletion with the native store unavailable.
	unavailable := errors.New("credential cleanup unavailable")
	blocked, err := identity.NewCredentialRevoker(pool, &personalRevocationAuthority{Runtime: authentication, err: unavailable})
	if err != nil {
		t.Fatal(err)
	}
	retrying, err := identity.NewUserService(pool, authentication, requestAuthorizer, administration, blocked, providers, mutationLocker)
	if err != nil {
		t.Fatal(err)
	}
	if err := retrying.Delete(adminCtx, admin, ownerID); !errors.Is(err, unavailable) {
		t.Fatal("deletion hid a failed cleanup", err)
	}
	if current, err := pool.UserByID(ctx, ownerID); err != nil || current.Status != db.IdentityStatusDeleting {
		t.Fatalf("failed deletion state = %q, %v", current.Status, err)
	}
	if token, err := pool.APITokenByID(ctx, tokenID); err != nil || token.DisabledAt != nil {
		t.Fatalf("pending deletion changed the credential's disabled timestamp: %v, %v", token.DisabledAt, err)
	}
	if _, err := pool.ActiveAPIToken(ctx, tokenID, false); !errors.Is(err, db.ErrAPITokenNotFound) {
		t.Fatalf("credential of a deleting user = %v; want not found", err)
	}
	if err := userService.Delete(adminCtx, admin, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.UserByID(ctx, ownerID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatal("deleted user remains in the directory", err)
	}
	if _, err := authentication.MachineTokenID(ctx, raw); err == nil {
		t.Fatal("deleted user's Dex credential is still valid")
	}
	if tokens, err := pool.ListAPITokensByUser(ctx, ownerID); err != nil || len(tokens) != 0 {
		t.Fatal("deleted user's personal tokens remain", err)
	}

	if memberships, err := authorization.ReadEnvironmentGrants(ctx, resource.EnvironmentID, owner); err != nil || len(memberships) != 0 {
		t.Fatal("deleted user's memberships remain", err)
	}
	if memberships, err := authorization.ListGroupMembers(ctx, groupID); err != nil || len(memberships) != 0 {
		t.Fatal("deleted user's group memberships remain", err)
	}
}

type personalRevocationAuthority struct {
	*dex.Runtime
	key      [sha256.Size]byte
	sessions []string
	err      error
}

func (a *personalRevocationAuthority) RevokeIdentitySessions(_ context.Context, user db.UserRecord) error {
	if a.err != nil {
		return a.err
	}
	if len(user.UpstreamKey) == sha256.Size && [sha256.Size]byte(user.UpstreamKey) == a.key {
		a.sessions = nil
	}
	return nil
}
