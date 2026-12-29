package httpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/auth/admission"
	"github.com/izenadns/izena/internal/secrets"
)

type admissionStoreFake struct {
	mu      sync.Mutex
	counts  map[string]int
	failure error
}

func (s *admissionStoreFake) TakeAuthenticationAdmission(_ context.Context, bucket []byte, maximum int) (bool, time.Duration, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[string(bucket)]++
	return s.counts[string(bucket)] <= maximum, 8500 * time.Millisecond, s.failure
}

func newHTTPAdmission(t *testing.T, store *admissionStoreFake) *admission.Limiter {
	t.Helper()
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := admission.NewLimiter(store, key)
	if err != nil {
		t.Fatal(err)
	}
	return limiter
}

func TestAuthenticationAdmissionProtectsDexAndIgnoresSpoofedAddresses(t *testing.T) {
	store := &admissionStoreFake{counts: map[string]int{}}
	calls := 0
	handler := AuthenticationAdmission(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}), newHTTPAdmission(t, store), nil, func(w http.ResponseWriter, status int) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte("login recovery"))
	})
	for index := range 11 {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/local/login", nil)
		request.Header.Set("X-Forwarded-For", time.Unix(int64(index), 0).String())
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if index < 10 && recorder.Code != http.StatusNoContent {
			t.Fatal("legitimate authentication request rejected too early")
		}
		if index == 10 && (recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != "9" || recorder.Header().Get("Cache-Control") != "no-store" || !strings.Contains(recorder.Body.String(), "authentication_rate_limited")) {
			t.Fatal("authentication limit did not return a safe retryable response")
		}
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/auth/local/login", nil)
	request.Header.Set("Sec-Fetch-Dest", "document")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != "9" || recorder.Header().Get(RequestIDHeader) == "" || recorder.Body.String() != "login recovery" {
		t.Fatal("document throttling lost retry metadata or returned a JSON problem")
	}
	if calls != 10 {
		t.Fatal("blocked credentials reached Dex")
	}
}

func TestAuthenticationAdmissionClassifiesAllIssuerMethodsWithoutBlockingRecovery(t *testing.T) {
	for _, test := range []struct {
		method, path string
		kind         admission.Kind
	}{
		{"GET", "/auth/login", admission.Login}, {"GET", "/auth", admission.Login}, {"GET", "/auth/local", admission.Login},
		{"GET", "/auth/local/login", admission.Login}, {"GET", "/auth/callback", admission.Login},
		{"POST", "/auth/login", admission.Credentials}, {"POST", "/auth/local/login", admission.Credentials},
		{"GET", "/approval", admission.Login}, {"POST", "/approval", admission.Credentials},
		{"GET", "/userinfo", admission.Credentials}, {"POST", "/userinfo", admission.Credentials},
		{"GET", "/session/ended", 0}, {"POST", "/auth/logout", 0}, {"GET", "/logout", 0}, {"POST", "/logout", 0},
		{"GET", "/callback", admission.Login}, {"POST", "/callback/saml", 0}, {"GET", "/auth/oidc", admission.Login},
		{"GET", "/auth/ldap/login", admission.Login}, {"POST", "/auth/ldap/login", admission.Credentials},
		{"POST", "/token", admission.Credentials}, {"POST", "/token/introspect", admission.Credentials}, {"GET", "/token", 0}, {"GET", "/auth/missing", 0}, {"PUT", "/auth/local/login", 0},
		{"GET", "/keys", 0}, {"GET", "/.well-known/openid-configuration", 0}, {"GET", "/api/v1/session", 0},
	} {
		if kind := authenticationAdmissionKind(test.method, test.path); kind != test.kind {
			t.Fatalf("admission classification for %s %s = %d, want %d", test.method, test.path, kind, test.kind)
		}
	}
}

func TestAuthenticationAdmissionFailsClosedWithoutLeakingDependencyDetails(t *testing.T) {
	store := &admissionStoreFake{counts: map[string]int{}, failure: errors.New("private dependency detail")}
	handler := AuthenticationAdmission(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("failed admission reached authentication") }), newHTTPAdmission(t, store), nil, http.ResponseWriter.WriteHeader)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/login", nil))
	if recorder.Code != http.StatusServiceUnavailable || strings.Contains(recorder.Body.String(), "private dependency") || recorder.Header().Get(RequestIDHeader) == "" {
		t.Fatal("admission failure did not fail closed with safe correlated diagnostics")
	}
}

func TestAuthenticationAdmissionHoldsCapacityThroughDownstreamWork(t *testing.T) {
	store := &admissionStoreFake{counts: map[string]int{}}
	entered, release := make(chan struct{}, 8), make(chan struct{})
	var calls atomic.Int32
	handler := AuthenticationAdmission(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}), newHTTPAdmission(t, store), nil, http.ResponseWriter.WriteHeader)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/login", nil))
		})
	}
	defer func() { close(release); group.Wait() }()
	for range 8 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("authentication handlers did not enter bounded work")
		}
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/login", nil))
	if recorder.Code != http.StatusTooManyRequests || calls.Load() != 8 {
		t.Fatal("downstream credential work exceeded the local concurrency cap")
	}
}
