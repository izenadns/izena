package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/config"
)

func TestColdLoginWaitsForBrowserInitializationBeforeCreatingState(t *testing.T) {
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	for range 2 {
		response := httptest.NewRecorder()
		loginHandler(cfg, nil).ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.PublicURL+"/auth/login?return_to=%2Fidentities", nil))
		if response.Code != http.StatusOK || len(response.Result().Cookies()) != 0 || response.Header().Get("Location") != "" {
			t.Fatal("cold login minted competing browser bindings or state before browser coordination")
		}
		if !strings.Contains(response.Body.String(), `/static/browser-flow.js`) || !strings.Contains(response.Body.String(), `theme-navbar`) || !strings.Contains(response.Body.String(), `/theme/favicon.svg`) {
			t.Fatal("initialization did not use the shared authentication frame/assets")
		}
	}
}

func TestBrowserInitializationModesRequireSameOriginAndDoNotRedirect(t *testing.T) {
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	handler := loginHandler(cfg, nil)
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		mode := "create"
		if method == http.MethodGet {
			mode = "check"
		}
		for _, origin := range []string{"", "https://attacker.example.test"} {
			request := httptest.NewRequestWithContext(t.Context(), method, cfg.PublicURL+"/auth/login?initialize_browser_flow="+mode, nil)
			if origin != "" {
				request.Header.Set("Origin", origin)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden || len(response.Result().Cookies()) != 0 || response.Header().Get("Location") != "" {
				t.Fatal("untrusted initialization created browser state")
			}
		}
	}
	create := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/login?initialize_browser_flow=create", nil)
	create.Header.Set("Origin", cfg.PublicURL)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, create)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusNoContent || len(cookies) != 1 || !validBrowserFlow(cookies[0].Value) || !cookies[0].HttpOnly || !cookies[0].Secure || response.Header().Get("Location") != "" || response.Body.Len() != 0 {
		t.Fatal("initialization did not create only an opaque browser-flow cookie")
	}
	for _, present := range []bool{false, true} {
		check := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.PublicURL+"/auth/login?initialize_browser_flow=check", nil)
		check.Header.Set("Referer", cfg.PublicURL+"/auth/login")
		if present {
			check.AddCookie(cookies[0])
		}
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, check)
		expected := http.StatusConflict
		if present {
			expected = http.StatusNoContent
		}
		if result.Code != expected || len(result.Result().Cookies()) != 0 || result.Header().Get("Location") != "" || result.Body.Len() != 0 {
			t.Fatal("cookie acceptance check created state or failed to detect blocked cookies")
		}
	}
}

func initializeSecurityBrowserFlow(t *testing.T, cfg *config.Config) *http.Cookie {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/login?initialize_browser_flow=create", nil)
	request.Header.Set("Origin", cfg.PublicURL)
	response := httptest.NewRecorder()
	loginHandler(cfg, nil).ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusNoContent || len(cookies) != 1 {
		t.Fatal("could not initialize test browser flow")
	}
	return cookies[0]
}
