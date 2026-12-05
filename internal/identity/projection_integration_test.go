//go:build integration

package identity_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"

	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/secrets"
)

func TestVerifiedIdentityProjectionIsAtomicAndNeverLinksEmails(t *testing.T) {
	ctx := t.Context()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := pool.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t.Run("an LDAP hostname change preserves identities and mappings", func(t *testing.T) {
		var key [secrets.MasterKeySize]byte
		rand.Read(key[:])
		masterKey, err := secrets.NewMasterKey(key[:])
		clear(key[:])
		if err != nil {
			t.Fatal(err)
		}
		provider := &config.LDAPProvider{
			Host: "ldap.example.test:636", UserSearch: config.LDAPUserSearch{BaseDN: "dc=example,dc=test", IDAttr: "uid", EmailAttr: "mail"},
		}
		const issuerURL = "https://izena.example.test"
		start := func() {
			t.Helper()
			issuer, err := dex.NewRuntime(databaseURL, 20*time.Second, pool, issuerURL, masterKey, config.IdentityProvidersConfig{LDAP: provider}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			if err := issuer.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := issuer.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		start()
		directory, err := identity.NewDirectory(pool, []string{"ldap"})
		if err != nil {
			t.Fatal(err)
		}
		accountID := uuid.NewString()
		login := claims.Identity{
			Issuer: issuerURL, Provider: "ldap", AccountID: accountID,
			Email: accountID + "@example.test", EmailVerified: true, DisplayName: "LDAP operator",
		}
		user, err := directory.ResolveIdentity(ctx, login)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteUser(context.Background(), user.ID) })
		groupID := uuid.New()
		if _, err := pool.CreateGroup(ctx, db.GroupRecord{
			ID: groupID, Name: "Directory operators " + groupID.String(), DirectoryProvider: "ldap",
			DirectoryGroup: "operators", CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.DeleteGroup(context.Background(), groupID) })

		provider.Host = "new-ldap.example.test:636"
		start()
		resolved, err := directory.ResolveIdentity(ctx, login)
		if err != nil || resolved.ID != user.ID {
			t.Fatalf("LDAP identity after the hostname change = %s, %v; want %s", resolved.ID, err, user.ID)
		}
		matches, err := pool.DirectoryGroupIDs(ctx, "ldap", []string{"operators"})
		if err != nil || len(matches) != 1 || matches[0] != groupID {
			t.Fatalf("LDAP mapping after the hostname change = %v, %v; want %s", matches, err, groupID)
		}
	})
	directory, err := identity.NewDirectory(pool, []string{"local"})
	if err != nil {
		t.Fatal(err)
	}
	localID := uuid.New()
	email := localID.String() + "@example.test"
	local, err := pool.CreateUser(ctx, db.UserRecord{IdentityProvider: "local", ID: localID, Email: email, NormalizedEmail: email, DisplayName: "Local administrator", Status: "active", MustChangePassword: true})
	if err != nil {
		t.Fatal(err)
	}
	created := map[uuid.UUID]bool{localID: true}
	t.Cleanup(func() {
		for id := range created {
			_ = pool.DeleteUser(context.Background(), id)
		}
	})
	t.Run("only verified email redeems the matching pending user", func(t *testing.T) {
		id, ldapID := uuid.New(), uuid.New()
		email := id.String() + "@example.test"
		pending := db.UserRecord{ID: id, Email: email, NormalizedEmail: email, DisplayName: "Pending", Status: "active", IdentityProvider: "oidc"}
		reserved, err := pool.CreateExternalIdentityReservation(ctx, pending)
		if err != nil || reserved.ID != id || reserved.IdentityProvider != "oidc" || reserved.UpstreamKey != nil {
			t.Fatalf("pending user = %+v, %v", reserved, err)
		}
		created[id] = true
		duplicate := pending
		duplicate.ID = uuid.New()
		if _, err := pool.CreateExternalIdentityReservation(ctx, duplicate); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("duplicate OIDC reservation = %v, want conflict", err)
		}
		ldap := pending
		ldap.ID, ldap.IdentityProvider = ldapID, "ldap"
		if _, err := pool.CreateExternalIdentityReservation(ctx, ldap); err != nil {
			t.Fatalf("LDAP reservation sharing email = %v", err)
		}
		created[ldapID] = true
		login := claims.Identity{
			Issuer: "https://izena.example.test/auth", AccountID: id.String(),
			Provider: "oidc", Email: id.String() + "@Example.test", DisplayName: "Verified profile",
		}
		if _, err := directory.ResolveIdentity(ctx, login); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("unverified email redemption = %v, want conflict", err)
		}
		login.EmailVerified = true
		resolved, err := directory.ResolveIdentity(ctx, login)
		if err != nil || resolved.ID != id || resolved.IdentityProvider != login.Provider || resolved.Email != login.Email || resolved.NormalizedEmail != email || resolved.DisplayName != login.DisplayName {
			t.Fatalf("redeemed user = %+v, %v", resolved, err)
		}
		if _, err := pool.CreateExternalIdentityReservation(ctx, duplicate); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("reservation for bound OIDC identity = %v, want conflict", err)
		}
		if reservedLDAP, err := pool.UserByID(ctx, ldapID); err != nil || reservedLDAP.IdentityProvider != "ldap" || reservedLDAP.UpstreamKey != nil {
			t.Fatalf("OIDC redemption changed pending LDAP user: %+v, %v", reservedLDAP, err)
		}
	})
	verified := claims.Identity{
		Issuer:   "https://izena.example.test/auth/" + uuid.NewString(),
		Provider: "oidc", AccountID: localID.String(),
		Email: email, DisplayName: "Corporate profile",
	}
	// A UUID-shaped external subject and identical email must not choose the
	// bootstrap principal. Long opaque subjects must fit the bounded hash index.
	const callers = 12
	results := make(chan db.UserRecord, callers)
	failures := make(chan error, callers)
	var workers sync.WaitGroup
	for range callers {
		workers.Go(func() {
			var user db.UserRecord
			err := pool.Lock(ctx, func(lockContext context.Context) error {
				var err error
				user, err = directory.ResolveIdentity(lockContext, verified)
				return err
			})
			if err != nil {
				failures <- err
				return
			}
			results <- user
		})
	}
	workers.Wait()
	close(results)
	close(failures)
	for err := range failures {
		t.Errorf("concurrent first login: %v", err)
	}
	var projected db.UserRecord
	for user := range results {
		created[user.ID] = true
		if projected.ID == uuid.Nil {
			projected = user
		}
		if user.ID != projected.ID || user.ID == localID || user.IdentityProvider != "oidc" || user.MustChangePassword {
			t.Fatalf("incorrect or duplicate federated projection: %+v", user)
		}
	}
	if t.Failed() || projected.ID == uuid.Nil {
		t.Fatal("first-login projection failed")
	}
	// Projection is not provisioning permissions: the real embedded engine
	// must deny administration for the newly established principal.
	authorizationRuntime, err := authz.NewRuntime(pool, databaseURL, 20*time.Second, directory)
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
	if role, err := authorization.ResourceRole(ctx, authz.User(projected.ID), authz.System(), authz.RelationAdmin); err != nil || role != "" {
		t.Fatalf("first login administrator role = %q, %v; want no grant", role, err)
	}
	if found, err := pool.UserByID(ctx, localID); err != nil || found.Email != local.Email || found.IdentityProvider != "local" {
		t.Fatalf("external sign-in modified the local user: %+v, %v", found, err)
	}
	// Another connector with the same upstream ID/email remains independent.
	other := verified
	other.Provider = "ldap"
	second, err := directory.ResolveIdentity(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	created[second.ID] = true
	if second.ID == projected.ID || second.ID == localID {
		t.Fatal("cross-connector identity linking")
	}
	// Existing disabled state survives a successful login/profile refresh.
	now := time.Now()
	disabled, err := pool.SetUserStatus(ctx, projected.ID, "disabled", &now)
	if err != nil {
		t.Fatal(err)
	}
	key := claims.UpstreamKey(verified.Issuer, verified.Provider, verified.AccountID)
	if !bytes.Equal(disabled.UpstreamKey, key[:]) {
		t.Fatal("status change lost the external identity binding needed for revocation")
	}
	verified.Email, verified.DisplayName = "updated-"+email, "Updated upstream profile"
	updated, err := directory.ResolveIdentity(ctx, verified)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != projected.ID || updated.Status != "disabled" || updated.DisabledAt == nil || updated.Email != verified.Email || updated.DisplayName != verified.DisplayName {
		t.Fatal("profile refresh changed identity or reactivated a disabled principal")
	}
	// Another account in the same connector cannot claim a bound profile by email.
	for _, mutate := range []func(*claims.Identity){
		func(i *claims.Identity) { i.AccountID = "different-upstream" },
		func(i *claims.Identity) { i.Issuer = "https://other.example.test/auth" },
	} {
		conflict := verified
		mutate(&conflict)
		if _, err := directory.ResolveIdentity(ctx, conflict); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("binding conflict = %v", err)
		}
	}
	// The first local binding preserves its provisioned UUID and password gate.
	localClaims := claims.Identity{AccountID: localID.String(), Issuer: verified.Issuer, Provider: "local", Email: email, DisplayName: "Local administrator"}
	invalidLocal := localClaims
	invalidLocal.AccountID = uuid.Nil.String()
	if _, err := directory.ResolveIdentity(ctx, invalidLocal); !errors.Is(err, identity.ErrInvalidUser) {
		t.Fatalf("zero local account ID = %v; want invalid user", err)
	}
	bound, err := directory.ResolveIdentity(ctx, localClaims)
	if err != nil || bound.ID != local.ID || !bound.MustChangePassword {
		t.Fatalf("local identity binding: %+v, %v", bound, err)
	}
	if bound.UpstreamKey != nil {
		t.Fatal("local login wrote an external binding")
	}
	// Local credentials are provisioned only after their application user.
	// An orphan credential must not create a user or bypass its password gate.
	missingLocalID := uuid.New()
	created[missingLocalID] = true
	missingLocal := claims.Identity{
		AccountID: missingLocalID.String(), Issuer: verified.Issuer,
		Provider: "local",
		Email:    missingLocalID.String() + "@example.test", DisplayName: "Unprovisioned local user",
	}
	if _, err := directory.ResolveIdentity(ctx, missingLocal); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("unprovisioned local identity = %v, want not found", err)
	}
	if _, err := pool.UserByID(ctx, missingLocalID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("unprovisioned local identity created an application user: %v", err)
	}
	if err := pool.DeleteUser(ctx, localID); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.ResolveIdentity(ctx, localClaims); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("deleted local identity = %v, want not found", err)
	}
	if _, err := pool.UserByID(ctx, localID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("local identity recreated a deleted application user: %v", err)
	}
}
