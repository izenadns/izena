package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/config"
)

func TestColdLoginWaitsForBrowserInitializationBeforeCreatingState(t *testing.T) {
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	issuer := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.RequestURI() != "/" || request.Header.Get("Cookie") != "" {
			t.Fatal("cold login did not render Dex's home page with a fresh request")
		}
		writer.WriteHeader(http.StatusOK)
	})
	for _, cookie := range []string{"unrelated=example", browserFlowCookieName(cfg) + "=invalid"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.PublicURL+"/auth/login?return_to=%2Fidentities", nil)
		request.Header.Set("Cookie", cookie)
		loginHandler(cfg, nil, issuer).ServeHTTP(response, request)
		if response.Code != http.StatusOK || len(response.Result().Cookies()) != 0 || response.Header().Get("Location") != "" {
			t.Fatal("cold login minted competing browser bindings or state before browser coordination")
		}
	}
}

func TestBrowserFlowPostRequiresSameOriginAndDoesNotRedirect(t *testing.T) {
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	handler := loginHandler(cfg, nil, nil)
	for _, origin := range []string{"", "https://attacker.example.test"} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/login", nil)
		if origin != "" {
			request.Header.Set("Origin", origin)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || len(response.Result().Cookies()) != 0 || response.Header().Get("Location") != "" {
			t.Fatal("untrusted initialization created browser state")
		}
	}
	create := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/login", nil)
	create.Header.Set("Origin", cfg.PublicURL)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, create)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusNoContent || len(cookies) != 1 || !session.ValidBrowserFlow(cookies[0].Value) || !cookies[0].HttpOnly || !cookies[0].Secure || response.Header().Get("Location") != "" || response.Body.Len() != 0 {
		t.Fatal("initialization did not create only an opaque browser-flow cookie")
	}
	create.AddCookie(cookies[0])
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, create)
	if response.Code != http.StatusNoContent || len(response.Result().Cookies()) != 0 {
		t.Fatal("initialization replaced an existing browser-flow cookie")
	}
}

func initializeSecurityBrowserFlow(t *testing.T, cfg *config.Config) *http.Cookie {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/login", nil)
	request.Header.Set("Origin", cfg.PublicURL)
	response := httptest.NewRecorder()
	loginHandler(cfg, nil, nil).ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusNoContent || len(cookies) != 1 {
		t.Fatal("could not initialize test browser flow")
	}
	return cookies[0]
}
