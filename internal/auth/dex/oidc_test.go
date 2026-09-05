package dex

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/dexidp/dex/server/tokens"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
)

const claimsIssuer = "https://izena.example.test"

func dexSubject(t *testing.T, userID, connectorID string) string {
	t.Helper()
	subject, err := tokens.GenSubject(userID, connectorID)
	if err != nil {
		t.Fatal(err)
	}
	return subject
}

func TestExternalUpstreamUUIDIsNotALocalUserID(t *testing.T) {
	var claims dexIdentityClaims
	if err := json.Unmarshal([]byte(`{"email":"admin@example.test","federated_claims":{"connector_id":"corporate","user_id":"11111111-1111-1111-1111-111111111111"}}`), &claims); err != nil {
		t.Fatal(err)
	}
	subject := dexSubject(t, claims.FederatedClaims.UserID, claims.FederatedClaims.ConnectorID)
	identity, err := oidcIdentityFromClaims(claimsIssuer, subject, claims, map[string]string{"corporate": "oidc"})
	if err != nil {
		t.Fatal(err)
	}
	if identity.UserID != uuid.Nil {
		t.Fatal("an external connector's UUID was interpreted as a pre-existing local user ID")
	}
	if identity.Issuer != claimsIssuer || identity.Subject != subject || identity.ConnectorID != "corporate" || identity.ProviderKind != "oidc" || identity.UpstreamID != "11111111-1111-1111-1111-111111111111" {
		t.Fatal("verified issuer, subject or connector namespace was discarded")
	}
}

func TestOIDCIdentityFromClaimsUsesFederatedUserID(t *testing.T) {
	userID := uuid.New()
	identity, err := oidcIdentityFromClaims(claimsIssuer, dexSubject(t, userID.String(), "local"), dexIdentityClaims{
		Email:           "admin@example.test",
		Name:            "Izena Admin",
		FederatedClaims: &tokens.FederatedIDClaims{ConnectorID: "local", UserID: userID.String()},
	}, nil)
	if err != nil {
		t.Fatalf("oidcIdentityFromClaims() error = %v", err)
	}
	if !identity.Valid() || identity.UserID != userID || identity.Email != "admin@example.test" || identity.DisplayName != "Izena Admin" {
		t.Fatalf("identity = %+v, want user ID, email, and name from claims", identity)
	}
}

func TestOIDCIdentityFromClaimsFallsBackToPreferredUsername(t *testing.T) {
	userID := uuid.NewString()
	identity, err := oidcIdentityFromClaims(claimsIssuer, dexSubject(t, userID, "local"), dexIdentityClaims{
		DisplayName:     "admin@example.test",
		FederatedClaims: &tokens.FederatedIDClaims{ConnectorID: "local", UserID: userID},
	}, nil)
	if err != nil {
		t.Fatalf("oidcIdentityFromClaims() error = %v", err)
	}
	if identity.DisplayName != "admin@example.test" {
		t.Fatalf("display name = %q, want preferred username", identity.DisplayName)
	}
}

func TestOIDCIdentityFromClaimsRejectsMissingOrInvalidIdentityKeys(t *testing.T) {
	tests := []struct {
		issuer, subject string
		federated       *tokens.FederatedIDClaims
	}{
		{},
		{federated: &tokens.FederatedIDClaims{}},
		{claimsIssuer, dexSubject(t, uuid.Nil.String(), "local"), &tokens.FederatedIDClaims{ConnectorID: "local", UserID: uuid.Nil.String()}},
		{claimsIssuer, dexSubject(t, "not-a-uuid", "local"), &tokens.FederatedIDClaims{ConnectorID: "local", UserID: "not-a-uuid"}},
		{claimsIssuer, "subject", &tokens.FederatedIDClaims{UserID: uuid.NewString()}},
		{issuer: claimsIssuer, federated: &tokens.FederatedIDClaims{ConnectorID: "corporate", UserID: "upstream"}},
		{subject: "subject", federated: &tokens.FederatedIDClaims{ConnectorID: "corporate", UserID: "upstream"}},
		{claimsIssuer, "different-subject", &tokens.FederatedIDClaims{ConnectorID: "corporate", UserID: "upstream"}},
		{claimsIssuer, dexSubject(t, "upstream", "unknown"), &tokens.FederatedIDClaims{ConnectorID: "unknown", UserID: "upstream"}},
	}
	for _, test := range tests {
		value := dexIdentityClaims{FederatedClaims: test.federated}
		if _, err := oidcIdentityFromClaims(test.issuer, test.subject, value, map[string]string{"corporate": "oidc"}); !errors.Is(err, session.ErrOIDCIdentity) {
			t.Fatalf("oidcIdentityFromClaims(%+v) error = %v, want session.ErrOIDCIdentity", test, err)
		}
	}
}

func TestExternalUpstreamSubjectsRemainOpaque(t *testing.T) {
	for _, upstream := range []string{"directory:alice/123", " same subject ", "用戶", strings.Repeat("x", 1400)} {
		for _, connector := range []string{"corporate", "directory"} {
			subject := dexSubject(t, upstream, connector)
			identity, err := oidcIdentityFromClaims(claimsIssuer, subject, dexIdentityClaims{
				FederatedClaims: &tokens.FederatedIDClaims{ConnectorID: connector, UserID: upstream},
			}, map[string]string{"corporate": "oidc", "directory": "ldap"})
			if err != nil || identity.UserID != uuid.Nil || identity.UpstreamID != upstream || identity.ConnectorID != connector || identity.Subject != subject {
				t.Fatal("external identity keys were rejected, conflated or normalized")
			}
		}
	}
	for _, invalid := range []string{"", "line\nbreak", "null\x00byte", string([]byte{0xff}), strings.Repeat("x", 2049)} {
		for field := range 4 {
			issuer, subject := claimsIssuer, dexSubject(t, "upstream", "corporate")
			claims := dexIdentityClaims{FederatedClaims: &tokens.FederatedIDClaims{ConnectorID: "corporate", UserID: "upstream"}}
			switch field {
			case 0:
				issuer = invalid
			case 1:
				subject = invalid
			case 2:
				claims.FederatedClaims.ConnectorID = invalid
			case 3:
				claims.FederatedClaims.UserID = invalid
			}
			if _, err := oidcIdentityFromClaims(issuer, subject, claims, map[string]string{"corporate": "oidc"}); !errors.Is(err, session.ErrOIDCIdentity) {
				t.Fatal("an invalid identity key was accepted")
			}
		}
	}
}
