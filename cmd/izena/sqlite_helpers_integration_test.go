//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
)

func writeSQLiteTestFile(t *testing.T, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type sqliteTestListener struct {
	*http.Server
	listener net.Listener
	started  chan struct{}
}

func (s sqliteTestListener) ListenAndServe() error {
	close(s.started)
	return s.Serve(s.listener)
}

func startSQLiteApplication(t *testing.T, address string) (string, func()) {
	t.Helper()
	return startTestApplication(t, address, "", connectorhost.Bundled)
}

func startTestApplication(t *testing.T, address, publicURL string, loadConnectors connectorLoader) (string, func()) {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	origin := "http://" + listener.Addr().String()
	if publicURL == "" {
		publicURL = origin
	}
	t.Setenv(config.EnvPublicURL, publicURL)
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	deps, err := newDependencies(cfg, ctx, nil, loadConnectors)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	buildServices := deps.BuildServices
	started := make(chan struct{})
	deps.BuildServices = func() (app.Services, error) {
		services, err := buildServices()
		if err == nil {
			server, ok := services.HTTP.(*http.Server)
			if !ok {
				return app.Services{}, errors.New("application did not create an HTTP server")
			}
			services.HTTP = sqliteTestListener{Server: server, listener: listener, started: started}
		}
		return services, err
	}
	finished := make(chan struct{})
	var runErr error
	go func() {
		runErr = app.Run(ctx, *cfg, deps)
		close(finished)
	}()
	t.Cleanup(func() {
		cancel()
		<-finished
	})
	readyContext, readyCancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer readyCancel()
	select {
	case <-started:
	case <-finished:
		t.Fatalf("application stopped during startup: %v", runErr)
	case <-readyContext.Done():
		t.Fatal("application did not start serving")
	}
	return origin, func() {
		t.Helper()
		cancel()
		<-finished
		if runErr != nil {
			t.Fatalf("application shutdown: %v", runErr)
		}
	}
}

type sqliteBrowser struct {
	t      *testing.T
	origin *url.URL
	client *http.Client
}

func newSQLiteBrowser(t *testing.T, origin string) sqliteBrowser {
	t.Helper()
	parsed, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return sqliteBrowser{t: t, origin: parsed, client: &http.Client{
		Jar: jar, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b sqliteBrowser) newRequest(method, path, contentType, csrf string, body io.Reader) *http.Request {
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

func (b sqliteBrowser) do(method, path, contentType, csrf string, body io.Reader) *http.Response {
	b.t.Helper()
	response, err := b.client.Do(b.newRequest(method, path, contentType, csrf, body))
	if err != nil {
		b.t.Fatal("HTTP request failed")
	}
	return response
}

func (b sqliteBrowser) request(method, path string, payload any, csrf string, want int) []byte {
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
	defer response.Body.Close()
	if response.StatusCode != want {
		b.t.Fatalf("%s %s returned %d, want %d", method, path, response.StatusCode, want)
	}
	result, err := io.ReadAll(response.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return result
}

func (b sqliteBrowser) login(email, password string) {
	b.t.Helper()
	b.request(http.MethodPost, "/auth/login", nil, "", http.StatusNoContent)
	path := "/auth/login"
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
			return
		}
		location, err := response.Location()
		if err != nil || location.Host != b.origin.Host || strings.HasPrefix(location.Path, "/session/ended") {
			b.t.Fatal("login ended before callback")
		}
		path = location.RequestURI()
	}
	b.t.Fatal("login exceeded redirect limit")
}

func (b sqliteBrowser) session() api.Session {
	b.t.Helper()
	return decodeSQLiteResponse[api.Session](b.t, b.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusOK))
}

func decodeSQLiteResponse[T any](t *testing.T, body []byte) T {
	t.Helper()
	var response T
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(fmt.Errorf("decode HTTP response: %w", err))
	}
	return response
}
