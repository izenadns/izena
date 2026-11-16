package identity_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
)

type personalRevocationBindings struct {
	revoked      bool
	beforeRevoke func()
	tokens       []db.APITokenRecord
}

func (s *personalRevocationBindings) ListAPITokensByUser(context.Context, uuid.UUID) ([]db.APITokenRecord, error) {
	return s.tokens, nil
}

func (s *personalRevocationBindings) DeleteUserSessions(context.Context, uuid.UUID) error {
	if s.beforeRevoke != nil {
		s.beforeRevoke()
	}
	s.revoked = true
	return nil
}

type personalRevocationAuthority struct {
	active  map[[sha256.Size]byte]bool
	err     error
	revoked uuid.UUID
}

func (a *personalRevocationAuthority) RevokeLocalUserSessions(context.Context, uuid.UUID) error {
	return a.err
}

const revocationIssuer = "https://izena.example.test/auth"

func (a *personalRevocationAuthority) RevokeIdentitySessions(_ context.Context, key [sha256.Size]byte) error {
	if a.err != nil {
		return a.err
	}
	delete(a.active, key)
	return nil
}

func (a *personalRevocationAuthority) RevokeMachineCredential(_ context.Context, id uuid.UUID) error {
	a.revoked = id
	return nil
}

func TestCredentialRevokerRevokesNativeBeforeBindingCleanup(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		name := "disable"
		if deleting {
			name = "delete"
		}
		t.Run(name, func(t *testing.T) {
			key := claims.UpstreamKey(revocationIssuer, "corporate", "external-user")
			user := db.UserRecord{ID: uuid.New(), IdentityProvider: "corporate", UpstreamKey: key[:]}
			tokenID := uuid.New()
			native := &personalRevocationAuthority{active: map[[sha256.Size]byte]bool{key: true}}
			bindings := &personalRevocationBindings{tokens: []db.APITokenRecord{{ID: tokenID}}, beforeRevoke: func() {
				if native.active[key] {
					t.Fatal("binding revoked while the native session was still active")
				}
			}}
			revoker, err := identity.NewCredentialRevoker(bindings, native)
			if err != nil {
				t.Fatal(err)
			}
			if deleting {
				err = revoker.DeleteUserCredentials(t.Context(), user)
			} else {
				err = revoker.RevokeBrowserSessions(t.Context(), user)
			}
			if err != nil {
				t.Fatal(err)
			}
			if bindings.revoked == deleting || native.active[key] {
				t.Fatalf("binding revoked = %t, native session active = %t", bindings.revoked, native.active[key])
			}
			want := uuid.Nil
			if deleting {
				want = tokenID
			}
			if native.revoked != want {
				t.Fatalf("personal credential revoked = %s, want %s", native.revoked, want)
			}
		})
	}
}

func TestCredentialRevokerRetriesNativeRevocationAfterFailure(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		name := "disable"
		if deleting {
			name = "delete"
		}
		t.Run(name, func(t *testing.T) {
			key := claims.UpstreamKey(revocationIssuer, "corporate", "external-user")
			user := db.UserRecord{ID: uuid.New(), IdentityProvider: "corporate", UpstreamKey: key[:]}
			bindings := &personalRevocationBindings{}
			unavailable := errors.New("native authority unavailable")
			native := &personalRevocationAuthority{active: map[[sha256.Size]byte]bool{key: true}, err: unavailable}
			revoker, err := identity.NewCredentialRevoker(bindings, native)
			if err != nil {
				t.Fatal(err)
			}
			revoke := func() error {
				if deleting {
					return revoker.DeleteUserCredentials(t.Context(), user)
				}
				return revoker.RevokeBrowserSessions(t.Context(), user)
			}
			if err := revoke(); !errors.Is(err, unavailable) {
				t.Fatalf("revocation = %v, want native authority failure", err)
			}
			if bindings.revoked || !native.active[key] {
				t.Fatalf("failed revocation discarded the retryable session reference: revoked = %t, active = %t", bindings.revoked, native.active[key])
			}
			native.err = nil
			if err := revoke(); err != nil {
				t.Fatal(err)
			}
			if bindings.revoked == deleting || native.active[key] {
				t.Fatal("retry did not revoke the native session and handle the binding as expected")
			}
		})
	}
}
