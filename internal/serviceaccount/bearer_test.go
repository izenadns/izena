package serviceaccount

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type bearerTokens struct {
	users   personalUsers
	values  map[uuid.UUID]db.APITokenRecord
	lookups int
	err     error
}

func (r *bearerTokens) ActiveAPIToken(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	r.lookups++
	if r.err != nil {
		return db.APITokenRecord{}, r.err
	}
	value, ok := r.values[id]
	if !ok || value.DisabledAt != nil {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	if value.UserID != uuid.Nil {
		owner := r.users[value.UserID]
		if owner.Status != "active" || owner.MustChangePassword {
			return db.APITokenRecord{}, db.ErrAPITokenNotFound
		}
	}
	return value, nil
}

func newBearerFixture(t *testing.T) (*BearerAuthenticator, *bearerTokens, uuid.UUID, uuid.UUID, string) {
	t.Helper()
	accountID := uuid.New()
	tokens := &bearerTokens{values: map[uuid.UUID]db.APITokenRecord{}}
	tokenID := uuid.New()
	plaintext := uuid.NewString() + "." + uuid.NewString() + "." + uuid.NewString()
	authority := &fakeCredentialAuthority{tokens: map[string]uuid.UUID{plaintext: tokenID}}
	tokens.values[tokenID] = db.APITokenRecord{ID: tokenID, ServiceAccountID: accountID, Name: "ci", CreatedAt: time.Now().UTC()}
	authenticator, err := NewBearerAuthenticator(tokens, authority)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator, tokens, accountID, tokenID, plaintext
}

func tokenSecretWithDifferentLastByte(token string) string {
	index := strings.LastIndexByte(token, '.')
	secret := []byte(token[index+1:])
	if secret[len(secret)-1] == 'A' {
		secret[len(secret)-1] = 'B'
	} else {
		secret[len(secret)-1] = 'A'
	}
	return token[:index+1] + string(secret)
}

func TestEveryMachineRequestRequiresAuthorityApproval(t *testing.T) {
	authenticator, _, _, _, raw := newBearerFixture(t)
	authority := authenticator.authority.(*fakeCredentialAuthority)
	for range 2 {
		if _, err := authenticator.authenticate(t.Context(), raw); err != nil {
			t.Fatal(err)
		}
	}
	if authority.calls != 2 {
		t.Fatal("machine identity approval was cached")
	}
	authority.err = errors.New("Dex unavailable")
	if _, err := authenticator.authenticate(t.Context(), raw); !errors.Is(err, ErrBearerUnavailable) {
		t.Fatal("machine identity bypassed Dex")
	}
}

func TestBearerDependencyFailuresRemainUnavailableAndFailClosed(t *testing.T) {
	for _, failure := range []string{"authority", "token lookup"} {
		t.Run(failure, func(t *testing.T) {
			authenticator, tokens, _, _, raw := newBearerFixture(t)
			private := errors.New("private dependency diagnostic")
			switch failure {
			case "authority":
				authenticator.authority.(*fakeCredentialAuthority).err = private
			case "token lookup":
				tokens.err = private
			}
			token, err := authenticator.authenticate(t.Context(), raw)
			if token.ID != uuid.Nil || !errors.Is(err, ErrBearerUnavailable) || err.Error() != ErrBearerUnavailable.Error() {
				t.Fatalf("dependency failure returned a principal or lost its safe availability category: %v", err)
			}
		})
	}
}

func TestBearerWrongSecretIsIndistinguishableFromUnknown(t *testing.T) {
	authenticator, _, _, _, plaintext := newBearerFixture(t)
	wrong := tokenSecretWithDifferentLastByte(plaintext)
	unknown := strings.Replace(plaintext, plaintext[:strings.IndexByte(plaintext, '.')], uuid.NewString(), 1)
	wrongErr := func() error { _, err := authenticator.authenticate(context.Background(), wrong); return err }()
	unknownErr := func() error { _, err := authenticator.authenticate(context.Background(), unknown); return err }()
	if !errors.Is(wrongErr, ErrBearerAuthentication) || !errors.Is(unknownErr, ErrBearerAuthentication) || wrongErr.Error() != unknownErr.Error() {
		t.Fatalf("wrong secret error = %v, unknown error = %v", wrongErr, unknownErr)
	}
}

func TestBearerRejectsDisabledAndDeletedTokens(t *testing.T) {
	authenticator, tokens, _, tokenID, plaintext := newBearerFixture(t)
	token := tokens.values[tokenID]
	disabled := time.Now().UTC()
	token.DisabledAt = &disabled
	tokens.values[tokenID] = token
	if _, err := authenticator.authenticate(t.Context(), plaintext); !errors.Is(err, ErrBearerAuthentication) {
		t.Fatalf("disabled token error = %v", err)
	}
	delete(tokens.values, tokenID)
	if _, err := authenticator.authenticate(t.Context(), plaintext); !errors.Is(err, ErrBearerAuthentication) {
		t.Fatalf("deleted token error = %v", err)
	}

}

func TestBearerMalformedInputDoesNoDatabaseLookup(t *testing.T) {
	authenticator, tokens, _, _, _ := newBearerFixture(t)
	for _, raw := range []string{"", "basic abc", "izn_sa_bad.secret"} {
		before := tokens.lookups
		if _, err := authenticator.authenticate(context.Background(), raw); !errors.Is(err, ErrBearerAuthentication) {
			t.Fatalf("Authenticate(%q) error = %v", raw, err)
		}
		if tokens.lookups != before {
			t.Fatalf("Authenticate(%q) performed a database lookup", raw)
		}
	}
}

func TestBearerRequestResolvesPrincipalAndRejectsAmbiguousHeaders(t *testing.T) {
	authenticator, _, accountID, tokenID, plaintext := newBearerFixture(t)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer "+plaintext)
	_, principal, err := authenticator.AuthenticateRequest(request)
	if err != nil || (principal.Identity() != authz.ServiceAccount(accountID.String()) || principal.CredentialID != tokenID.String()) {
		t.Fatalf("request principal = %+v, %v", principal, err)
	}
	request.Header.Add("Authorization", "Basic abc")
	if _, _, err := authenticator.AuthenticateRequest(request); !errors.Is(err, ErrBearerAuthentication) {
		t.Fatalf("ambiguous authorization error = %v", err)
	}
}

func TestBearerAdmissionReusesOnlyTheReadCredential(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			bearer, tokens, _, tokenID, raw := newBearerFixture(t)
			authorizer, err := authz.NewRequestAuthorizer(
				struct{ authz.RelationshipChecker }{}, struct{ authz.PrincipalActivity }{}, tokens.ActiveAPIToken, nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequestWithContext(t.Context(), method, "/", nil)
			request.Header.Set("Authorization", "Bearer "+raw)
			ctx, principal, err := bearer.AuthenticateRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			if method == http.MethodPost {
				delete(tokens.values, tokenID)
				if _, err := authorizer.Admit(ctx, principal); !errors.Is(err, authz.ErrForbidden) || tokens.lookups != 2 {
					t.Fatalf("write admission = %v after %d lookups, want fresh denial", err, tokens.lookups)
				}
				return
			}

			if _, err := authorizer.Admit(ctx, principal); err != nil || tokens.lookups != 1 {
				t.Fatalf("read admission = %v after %d lookups, want one", err, tokens.lookups)
			}
		})
	}
}
