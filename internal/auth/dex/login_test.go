package dex

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	directory "github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
)

func newPasswordLoginRequest(t *testing.T, handler http.Handler, connectorID, email, password string) *http.Request {
	t.Helper()
	query := url.Values{
		"client_id": {clientID}, "redirect_uri": {"https://izena.example.test/auth/callback"},
		"response_type": {"code"}, "scope": {"openid email profile"}, "state": {uuid.NewString()},
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/"+connectorID+"?"+query.Encode(), nil))
	if response.Code != http.StatusFound {
		t.Fatalf("password sign-in initialization returned %d", response.Code)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, response.Header().Get("Location"), strings.NewReader(url.Values{"login": {email}, "password": {password}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return request
}

func TestDisabledLocalLoginReadsItsFormBeforeAcquiringResetLock(t *testing.T) {
	issuer := newMemoryIssuer(t)
	issuer.providers = config.IdentityProvidersConfig{Providers: []config.IdentityProvider{testLDAPProvider("directory", "Directory")}, PasswordMethodOrder: []string{"ldap"}}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	store, err := issuer.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	// A request created before local sign-in was disabled may still exist in
	// Dex. Its body must not turn the reset lock into a network read lock.
	state := uuid.NewString()
	if err := store.CreateAuthRequest(t.Context(), dexstorage.AuthRequest{ID: state, ClientID: clientID, ConnectorID: "local", Expiry: time.Now().Add(time.Minute), Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	body := strings.NewReader(url.Values{"login": {"local@example.test"}, "password": {uuid.NewString()}}.Encode())
	locker := &localLoginLocker{before: func() {
		if body.Len() != 0 {
			t.Fatal("local sign-in acquired the reset lock before reading its form")
		}
	}}
	issuer.locker = locker
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/local/login?state="+state, body)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if locker.calls != 1 {
		t.Fatal("persisted local sign-in skipped the reset lock")
	}
}

type localLoginLocker struct {
	before, after func()
	calls         int
}

type countingPasswordStorage struct {
	dexstorage.Storage
	reads int
}

func (s *countingPasswordStorage) GetPassword(ctx context.Context, email string) (dexstorage.Password, error) {
	s.reads++
	return s.Storage.GetPassword(ctx, email)
}

func (l *localLoginLocker) WithAdvisoryLock(ctx context.Context, key int64, fn func(context.Context) error) error {
	if key != locking.MembershipMutationLockKey {
		return ErrInvalidIdentity
	}
	l.calls++
	if l.before != nil {
		l.before()
	}
	err := fn(ctx)
	if l.after != nil {
		l.after()
	}
	return err
}

func TestLocalPasswordVerificationAndSessionPublicationRemainInsideResetLock(t *testing.T) {
	for _, reset := range []bool{false, true} {
		name := "session publication"
		if reset {
			name = "password reset while waiting"
		}
		t.Run(name, func(t *testing.T) {
			issuer := newMemoryIssuer(t)
			counted := &countingPasswordStorage{Storage: issuer.storage.store}
			issuer.storage.store = counted
			if err := issuer.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = issuer.Close(context.Background()) })
			passwords, err := NewPasswordAdapter(issuer.storage, 12, 72)
			if err != nil {
				t.Fatal(err)
			}
			identity := directory.LocalIdentity{UserID: uuid.NewString(), Email: "local@example.test"}
			password := []byte(uuid.NewString())
			if err := passwords.Create(t.Context(), identity, password); err != nil {
				t.Fatal(err)
			}
			store, err := issuer.storage.storeBackend()
			if err != nil {
				t.Fatal(err)
			}
			locker := &localLoginLocker{after: func() {
				sessions, err := store.ListAuthSessions(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if reset && len(sessions) != 0 || !reset && len(sessions) != 1 {
					t.Fatal("local verification or session publication escaped the reset lock")
				}
			}}
			if reset {
				locker.before = func() {
					if err := passwords.ReplacePassword(t.Context(), identity, []byte(uuid.NewString())); err != nil {
						t.Fatal(err)
					}
				}
			}
			issuer.locker = locker
			handler, err := issuer.Handler()
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			counted.reads = 0
			handler.ServeHTTP(response, newPasswordLoginRequest(t, handler, "local", identity.Email, string(password)))
			if locker.calls != 1 {
				t.Fatal("local sign-in did not acquire the password reset lock")
			}
			if reset && response.Code != http.StatusUnauthorized || !reset && response.Code != http.StatusSeeOther {
				t.Fatalf("local password verification returned %d", response.Code)
			}
			if !reset && counted.reads != 1 {
				t.Fatalf("single-source login verified the password %d times, want once", counted.reads)
			}
		})
	}
}
