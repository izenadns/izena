//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/api"
)

type integrationBrowser struct {
	t      *testing.T
	origin *url.URL
	client *http.Client
}

func newIntegrationBrowser(t *testing.T, origin string) integrationBrowser {
	t.Helper()
	parsed, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return integrationBrowser{t: t, origin: parsed, client: &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b integrationBrowser) newRequest(method, path, contentType, csrf string, body io.Reader) *http.Request {
	b.t.Helper()
	target, err := b.origin.Parse(path)
	if err != nil || target.Host != b.origin.Host {
		b.t.Fatal("request left the test origin")
	}
	request, err := http.NewRequestWithContext(b.t.Context(), method, target.String(), body)
	if err != nil {
		b.t.Fatal(err)
	}
	if method != http.MethodGet {
		request.Header.Set("Origin", b.origin.String())
		request.Header.Set("Referer", b.origin.String()+"/")
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	return request
}

func (b integrationBrowser) do(method, path, contentType, csrf string, body io.Reader) *http.Response {
	b.t.Helper()
	response, err := b.client.Do(b.newRequest(method, path, contentType, csrf, body))
	if err != nil {
		b.t.Fatal("HTTP request failed")
	}
	if b.origin.Scheme == "https" {
		for _, cookie := range response.Cookies() {
			if cookie.Name == "__Host-izena_session" || cookie.Name == "__Host-izena_browser_flow" {
				if !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" {
					b.t.Errorf("unexpected host cookie policy for %s", cookie.Name)
				}
			}
		}
	}
	return response
}

func (b integrationBrowser) request(method, path string, payload any, csrf string, want int) []byte {
	b.t.Helper()
	var body io.Reader
	var contentType string
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			b.t.Fatal(err)
		}
		body, contentType = bytes.NewReader(encoded), "application/json"
	}
	response := b.do(method, path, contentType, csrf, body)
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != want {
		b.t.Fatalf("%s %s returned %d, want %d", method, path, response.StatusCode, want)
	}
	result, err := io.ReadAll(response.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return result
}

func (b integrationBrowser) login(email, password string) {
	b.t.Helper()
	b.loginWithReturnTo(email, password, "")
}

func (b integrationBrowser) loginWithReturnTo(email, password, destination string) string {
	b.t.Helper()
	b.request(http.MethodPost, "/auth/login", nil, "", http.StatusNoContent)
	path := "/auth/login"
	if destination != "" {
		path += "?return_to=" + url.QueryEscape(destination)
	}
	for range 12 {
		if strings.HasPrefix(path, "/auth/callback?") {
			b.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusUnauthorized)
		}
		response := b.do(http.MethodGet, path, "", "", nil)
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK && strings.Contains(path, "/auth/local/login?") {
			if policies := response.Header.Values("Content-Security-Policy"); len(policies) != 1 || !strings.Contains(policies[0], "base-uri 'none'") {
				b.t.Fatal("password form did not receive Dex's content security policy")
			}
			form := url.Values{"login": {email}, "password": {password}}
			response = b.do(http.MethodPost, path, "application/x-www-form-urlencoded", "", strings.NewReader(form.Encode()))
			_ = response.Body.Close()
		}
		if response.StatusCode != http.StatusFound && response.StatusCode != http.StatusSeeOther {
			b.t.Fatalf("login did not redirect, status %d", response.StatusCode)
		}
		if strings.HasPrefix(path, "/auth/callback?") {
			return response.Header.Get("Location")
		}
		location, err := response.Location()
		if err != nil || location.Host != b.origin.Host || location.Scheme != b.origin.Scheme || strings.HasPrefix(location.Path, "/session/ended") {
			b.t.Fatal("login ended before callback")
		}
		path = location.RequestURI()
	}
	b.t.Fatal("login exceeded redirect limit")
	return ""
}

func (b integrationBrowser) discardCookie(name string) {
	b.t.Helper()
	for _, cookie := range b.client.Jar.Cookies(b.origin) {
		if cookie.Name == name {
			cookie.Path, cookie.MaxAge = "/", -1
			b.client.Jar.SetCookies(b.origin, []*http.Cookie{cookie})
			return
		}
	}
	b.t.Fatalf("missing cookie %s", name)
}

func (b integrationBrowser) session() api.Session {
	b.t.Helper()
	return decodeResponse[api.Session](b.t, b.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusOK))
}

func apiResponse(t *testing.T, res *httptest.ResponseRecorder, status int) []byte {
	t.Helper()
	if res.Code != status {
		t.Fatalf("HTTP %d, want %d", res.Code, status)
	}
	return res.Body.Bytes()
}

func decodeResponse[T any](t *testing.T, body []byte) T {
	t.Helper()
	var response T
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(fmt.Errorf("decode HTTP response: %w", err))
	}
	return response
}
