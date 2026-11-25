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
	values     map[uuid.UUID]db.APITokenRecord
	lookups    int
	withGrants bool
	err        error
}

func (r *bearerTokens) ActiveAPIToken(_ context.Context, id uuid.UUID, withGrants bool) (db.APITokenRecord, error) {
	r.lookups++
	r.withGrants = withGrants
	if r.err != nil {
		return db.APITokenRecord{}, r.err
	}
	value, ok := r.values[id]
	if !ok || value.DisabledAt != nil {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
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
	authorizer, err := authz.NewRequestAuthorizer(
		func(context.Context, authz.Principal, authz.Resource, ...authz.Relation) (authz.Relation, error) {
			panic("unexpected OpenFGA check during bearer admission")
		}, func(context.Context, authz.Principal) bool { panic("unexpected browser admission") }, tokens.ActiveAPIToken, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := NewBearerAuthenticator(authorizer, authority)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator, tokens, accountID, tokenID, plaintext
}

func bearerRequest(ctx context.Context, method, raw string) *http.Request {
	request := httptest.NewRequestWithContext(ctx, method, "/", nil)
	request.Header.Set("Authorization", "Bearer "+raw)
	return request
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
		if _, _, err := authenticator.AuthenticateRequest(bearerRequest(t.Context(), http.MethodGet, raw)); err != nil {
			t.Fatal(err)
		}
	}
	if authority.calls != 2 {
		t.Fatal("machine identity approval was cached")
	}
	authority.err = errors.New("Dex unavailable")
	if _, _, err := authenticator.AuthenticateRequest(bearerRequest(t.Context(), http.MethodGet, raw)); !errors.Is(err, ErrBearerUnavailable) {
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
			_, principal, err := authenticator.AuthenticateRequest(bearerRequest(t.Context(), http.MethodGet, raw))
			if principal != (authz.Principal{}) || !errors.Is(err, ErrBearerUnavailable) || err.Error() != ErrBearerUnavailable.Error() {
				t.Fatalf("dependency failure returned a principal or lost its safe availability category: %v", err)
			}
		})
	}
}

func TestBearerWrongSecretIsIndistinguishableFromUnknown(t *testing.T) {
	authenticator, _, _, _, plaintext := newBearerFixture(t)
	wrong := tokenSecretWithDifferentLastByte(plaintext)
	unknown := strings.Replace(plaintext, plaintext[:strings.IndexByte(plaintext, '.')], uuid.NewString(), 1)
	_, _, wrongErr := authenticator.AuthenticateRequest(bearerRequest(t.Context(), http.MethodGet, wrong))
	_, _, unknownErr := authenticator.AuthenticateRequest(bearerRequest(t.Context(), http.MethodGet, unknown))
	if !errors.Is(wrongErr, ErrBearerAuthentication) || !errors.Is(unknownErr, ErrBearerAuthentication) || wrongErr.Error() != unknownErr.Error() {
		t.Fatalf("wrong secret error = %v, unknown error = %v", wrongErr, unknownErr)
	}
}

func TestBearerRejectsDisabledDeletedAndMismatchedTokens(t *testing.T) {
	authenticator, tokens, _, tokenID, plaintext := newBearerFixture(t)
	token := tokens.values[tokenID]
	disabled := time.Now().UTC()
	token.DisabledAt = &disabled
	tokens.values[tokenID] = token
	request := bearerRequest(t.Context(), http.MethodGet, plaintext)
	if _, _, err := authenticator.AuthenticateRequest(request); !errors.Is(err, ErrBearerAuthentication) {
		t.Fatalf("disabled token error = %v", err)
	}
	delete(tokens.values, tokenID)
	if _, _, err := authenticator.AuthenticateRequest(request); !errors.Is(err, ErrBearerAuthentication) {
		t.Fatalf("deleted token error = %v", err)
	}
	token.DisabledAt = nil
	for _, wrongID := range []uuid.UUID{uuid.Nil, uuid.New()} {
		token.ID = wrongID
		tokens.values[tokenID] = token
		if _, principal, err := authenticator.AuthenticateRequest(request); principal != (authz.Principal{}) || !errors.Is(err, ErrBearerAuthentication) {
			t.Fatalf("credential lookup with mismatched ID returned a principal or the wrong error: %v", err)
		}
	}
}

func TestBearerMalformedInputDoesNoDatabaseLookup(t *testing.T) {
	authenticator, tokens, _, _, _ := newBearerFixture(t)
	for _, raw := range []string{"", "basic abc", "izn_sa_bad.secret"} {
		before := tokens.lookups
		if _, _, err := authenticator.AuthenticateRequest(bearerRequest(t.Context(), http.MethodGet, raw)); !errors.Is(err, ErrBearerAuthentication) {
			t.Fatalf("Authenticate(%q) error = %v", raw, err)
		}
		if tokens.lookups != before {
			t.Fatalf("Authenticate(%q) performed a database lookup", raw)
		}
	}
}

func TestBearerRequestResolvesPrincipalAndRejectsAmbiguousHeaders(t *testing.T) {
	authenticator, _, accountID, tokenID, plaintext := newBearerFixture(t)
	request := bearerRequest(t.Context(), http.MethodGet, plaintext)
	_, principal, err := authenticator.AuthenticateRequest(request)
	if err != nil || (principal.Identity() != authz.ServiceAccount(accountID) || principal.CredentialID != tokenID) {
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
			authorizer := bearer.authorizer
			request := bearerRequest(t.Context(), method, raw)
			ctx, principal, err := bearer.AuthenticateRequest(request)
			if err != nil {
				t.Fatal(err)
			}
			if tokens.withGrants != (method != http.MethodPost) {
				t.Fatal("admission must load the scope immediately only for reads")
			}
			if method == http.MethodPost {
				delete(tokens.values, tokenID)
				if _, err := authorizer.Admit(ctx, principal); !errors.Is(err, authz.ErrForbidden) || tokens.lookups != 2 || !tokens.withGrants {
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
