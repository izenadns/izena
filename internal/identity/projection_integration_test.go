//go:build integration

package identity_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/identity"
)

func TestVerifiedIdentityProjectionKeepsAccountsSeparate(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 4)
	directory, err := identity.NewDirectory(pool, []string{"local", "oidc", "ldap"})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(login claims.Identity) (db.UserRecord, error) {
		var user db.UserRecord
		err := pool.Lock(ctx, func(lockContext context.Context) error {
			var err error
			user, err = directory.ResolveIdentity(lockContext, login)
			return err
		})
		return user, err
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
		if eligible, err := directory.PrincipalEligibleForRetention(ctx, authz.User(id)); err != nil || eligible {
			t.Fatal("an unbound external user counted as a backup administrator", err)
		}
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
			Issuer: "https://app.example.test/auth", AccountID: id.String(),
			Provider: "oidc", Email: id.String() + "@Example.test", DisplayName: "Verified profile",
		}
		if _, err := resolve(login); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("unverified email redemption = %v, want conflict", err)
		}
		login.EmailVerified = true
		resolved, err := resolve(login)
		if err != nil || resolved.ID != id || resolved.IdentityProvider != login.Provider || resolved.Email != login.Email || resolved.NormalizedEmail != email || resolved.DisplayName != login.DisplayName {
			t.Fatalf("redeemed user = %+v, %v", resolved, err)
		}
		if _, err := pool.CreateExternalIdentityReservation(ctx, duplicate); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("reservation for bound OIDC identity = %v, want conflict", err)
		}
		if eligible, err := directory.PrincipalEligibleForRetention(ctx, authz.User(id)); err != nil || !eligible {
			t.Fatal("verified external user cannot retain administration", err)
		}
		if reservedLDAP, err := pool.UserByID(ctx, ldapID); err != nil || reservedLDAP.IdentityProvider != "ldap" || reservedLDAP.UpstreamKey != nil {
			t.Fatalf("OIDC redemption changed pending LDAP user: %+v, %v", reservedLDAP, err)
		}
	})
	verified := claims.Identity{
		Issuer:   "https://app.example.test/auth/" + uuid.NewString(),
		Provider: "oidc", AccountID: localID.String(),
		Email: email, EmailVerified: true, DisplayName: "Corporate profile",
	}
	// Concurrent first logins must converge on one identity, even when the
	// subject and email also identify a local account.
	const callers = 12
	results := make(chan db.UserRecord, callers)
	var workers sync.WaitGroup
	for range callers {
		workers.Go(func() {
			user, err := resolve(verified)
			if err != nil {
				t.Errorf("concurrent first login: %v", err)
				return
			}
			results <- user
		})
	}
	workers.Wait()
	close(results)
	var projected db.UserRecord
	for user := range results {
		created[user.ID] = true
		if projected.ID == uuid.Nil {
			projected = user
		}
		if user.ID != projected.ID || user.ID == localID || user.IdentityProvider != "oidc" || user.MustChangePassword {
			t.Fatal("incorrect or duplicate federated projection")
		}
	}
	if t.Failed() || projected.ID == uuid.Nil {
		t.Fatal("first-login projection failed")
	}
	if found, err := pool.UserByID(ctx, localID); err != nil || found.Email != local.Email || found.IdentityProvider != "local" {
		t.Fatalf("external sign-in modified the local user: %+v, %v", found, err)
	}
	// Another connector with the same upstream ID/email remains independent.
	other := verified
	other.Provider = "ldap"
	second, err := resolve(other)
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
	updated, err := resolve(verified)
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
		if _, err := resolve(conflict); !errors.Is(err, db.ErrUserConflict) {
			t.Fatalf("binding conflict = %v", err)
		}
	}
	// The first local binding preserves its provisioned UUID and password gate.
	localClaims := claims.Identity{AccountID: localID.String(), Issuer: verified.Issuer, Provider: "local", Email: email, DisplayName: "Local administrator"}
	invalidLocal := localClaims
	invalidLocal.AccountID = uuid.Nil.String()
	if _, err := resolve(invalidLocal); !errors.Is(err, identity.ErrInvalidUser) {
		t.Fatalf("zero local account ID = %v; want invalid user", err)
	}
	bound, err := resolve(localClaims)
	if err != nil || bound.ID != local.ID || !bound.MustChangePassword {
		t.Fatalf("local identity binding: %+v, %v", bound, err)
	}
	if bound.UpstreamKey != nil {
		t.Fatal("local login wrote an external binding")
	}
	// Local credentials are provisioned only after their application user.
	// An orphan credential must not create a user or bypass its password gate.
	if err := pool.DeleteUser(ctx, localID); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(localClaims); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("deleted local identity = %v, want not found", err)
	}
	if _, err := pool.UserByID(ctx, localID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("local identity recreated a deleted application user: %v", err)
	}
}
