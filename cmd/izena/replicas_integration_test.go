//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

const replicaOrigin = "IZENA_TEST_REPLICA_ORIGIN"

// Run the application in a separate process with its own Dex, OpenFGA
// and River workers. Closing stdin drains the replica.
func startReplica(t *testing.T, ctx context.Context, origin string) func() (*httputil.ReverseProxy, func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, executable, "-test.run=^TestPostgreSQLReplicas$") //nolint:gosec // Re-exec only this test binary with a literal test name.
	child.Env = append(os.Environ(), replicaOrigin+"="+origin)
	child.Stderr = os.Stderr
	address, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	control, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() {
		_ = control.Close()
		if err := child.Wait(); err != nil && !errors.Is(ctx.Err(), context.Canceled) {
			t.Errorf("replica exited: %v", err)
		}
	})
	t.Cleanup(stop)
	return func() (*httputil.ReverseProxy, func()) {
		t.Helper()
		scanner := bufio.NewScanner(address)
		for scanner.Scan() {
			u, err := url.Parse(scanner.Text())
			if err == nil && u.Scheme == "http" && u.Hostname() == "127.0.0.1" && u.Port() != "" {
				return httputil.NewSingleHostReverseProxy(u), stop
			}
		}
		stop()
		t.Fatal("replica did not publish its listener address")
		return nil, nil
	}
}

type replicaFixture struct {
	loader  func(*testing.T) resourceLoader
	prepare func(*testing.T, integrationBrowser, api.Session, *atomic.Pointer[httputil.ReverseProxy], *httputil.ReverseProxy) replicaChecks
}
type replicaChecks struct {
	joined    func(*httputil.ReverseProxy)
	surviving func()
}

func TestPostgreSQLReplicas(t *testing.T) {
	if origin := os.Getenv(replicaOrigin); origin != "" {
		address, stop := startTestApplication(t, "127.0.0.1:0", origin, replicaProduct.loader(t))
		defer stop()
		fmt.Println(address)
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	db.PostgreSQLTestURL(t)
	databaseURL := os.Getenv("IZENA_TEST_REPLICA_DATABASE_URL")
	if databaseURL == "" {
		t.Fatal("missing replica database")
	}
	// Exercise PostgreSQL's default search path even when Compose pins the role to public.
	t.Setenv("PGOPTIONS", `-c search_path="$user",public`)
	const email = "replica-admin@example.test"
	password := rand.Text()
	key := make([]byte, secrets.MasterKeySize)
	rand.Read(key)
	t.Setenv(config.EnvDevMode, "true")
	t.Setenv(config.EnvDatabaseURL, databaseURL)
	t.Setenv(config.EnvDatabaseMaxConns, "2")
	t.Setenv(config.EnvEncryptionKeyFile, writeTestFile(t, base64.StdEncoding.EncodeToString(key)))
	t.Setenv(config.EnvBootstrapEnvironmentName, "Default")
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "Replica administrator")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, writeTestFile(t, password))

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	front := httptest.NewUnstartedServer(nil)
	origin := "https://" + front.Listener.Addr().String()
	// Start both processes before waiting for either to finish bootstrap.
	startFirst, startPeer := startReplica(t, ctx, origin), startReplica(t, ctx, origin)
	first, stop := startFirst()
	defer stop()
	peer, stopPeer := startPeer()
	defer stopPeer()
	t.Run("installation work key", func(t *testing.T) {
		testInstallationWorkKey(t, databaseURL, key)
	})

	// Terminate TLS at the ingress and deliberately route sign-in, callback
	// and authenticated reads across the two newly bootstrapped processes.
	var backend atomic.Pointer[httputil.ReverseProxy]
	backend.Store(first)
	var split atomic.Bool
	split.Store(true)
	front.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if split.Load() {
			switch r.URL.Path {
			case "/auth/callback", "/auth/logout", "/api/v1/system/capabilities", "/token", "/api/v1/system/administrators", "/api/v1/service-accounts":
				peer.ServeHTTP(w, r)
				return
			}
		}
		backend.Load().ServeHTTP(w, r)
	})
	front.StartTLS()
	defer front.Close()
	browser := newIntegrationBrowser(t, origin)
	browser.client.Transport = front.Client().Transport
	browser.client.Timeout = 15 * time.Second
	page := browser.request(http.MethodGet, "/auth/login?return_to=%2Fidentities", nil, "", http.StatusOK)
	for _, marker := range []string{`theme-navbar`, `href="/fonts.css"`, `href="/favicon.svg"`, `src="/static/browser-flow.js"`} {
		if !bytes.Contains(page, []byte(marker)) {
			t.Fatalf("Dex's initialization page is missing %s", marker)
		}
	}
	newPassword := rand.Text()
	testCrossReplicaAuthentication(t, ctx, browser, email, password, newPassword)

	// Sign in on the survivor, then join the running installation with a fresh process.
	split.Store(false)
	stopPeer()
	if browser.loginWithReturnTo(email, newPassword, "") != "/" {
		t.Fatal("sign-in failed on the surviving replica")
	}
	session := browser.session()
	env := decodeResponse[api.Environment](t, browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "Replicated"}, session.CsrfToken, http.StatusCreated))
	base := "/api/v1/environments/" + env.Id.String()
	browser.request(http.MethodPatch, base, map[string]string{"name": "Renamed"}, session.CsrfToken, http.StatusOK)
	var checks replicaChecks
	if replicaProduct.prepare != nil {
		checks = replicaProduct.prepare(t, browser, session, &backend, first)
	}
	second, drain := startReplica(t, ctx, origin)()
	defer drain()
	backend.Store(second)
	if !reflect.DeepEqual(browser.session(), session) {
		t.Fatal("joining replica lost the existing browser session")
	}
	grants := decodeResponse[[]api.EnvironmentGrant](t, browser.request(http.MethodGet, base+"/grants", nil, "", http.StatusOK))
	if len(grants) != 1 || grants[0].PrincipalId != session.UserId || grants[0].Role != api.EnvironmentRoleOwner {
		t.Fatalf("joining replica lost environment ownership: %+v", grants)
	}
	history := decodeResponse[api.AuditPage](t, browser.request(http.MethodGet, base+"/audit-events?action=environment.create", nil, "", http.StatusOK))
	if len(history.Items) != 1 || history.Items[0].Action != "environment.create" || history.Items[0].EnvironmentId == nil || *history.Items[0].EnvironmentId != env.Id {
		t.Fatal("joining replica lost scoped history")
	}
	// Simultaneous tabs can renew the same native session on either replica.
	var renewals sync.WaitGroup
	for i := range 12 {
		replica := []*httputil.ReverseProxy{first, second}[i%2]
		req := browser.newRequest(http.MethodPost, "/api/v1/session/activity", "", session.CsrfToken, nil)
		for _, cookie := range browser.client.Jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
		renewals.Go(func() {
			res := httptest.NewRecorder()
			replica.ServeHTTP(res, req)
			var lifetime api.SessionLifetime
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &lifetime) != nil ||
				!lifetime.AbsoluteExpiresAt.Equal(session.AbsoluteExpiresAt) || !lifetime.IdleExpiresAt.After(session.IdleExpiresAt) {
				t.Errorf("concurrent session activity failed to renew only idle time (HTTP %d)", res.Code)
			}
		})
	}
	renewals.Wait()
	renewed := browser.session()
	if !renewed.IdleExpiresAt.After(session.IdleExpiresAt) {
		t.Fatal("activity was not persisted")
	}
	session.IdleExpiresAt = renewed.IdleExpiresAt
	if !reflect.DeepEqual(renewed, session) {
		t.Fatal("activity changed more than the idle deadline")
	}

	if checks.joined != nil {
		checks.joined(second)
	}
	stop()
	browser.request(http.MethodGet, "/health/ready", nil, "", http.StatusOK)
	if !reflect.DeepEqual(browser.session(), renewed) {
		t.Fatal("surviving replica lost the renewed session")
	}
	if checks.surviving != nil {
		checks.surviving()
	}
	browser.request(http.MethodDelete, base, nil, session.CsrfToken, http.StatusNoContent)
	testBlockedNativeLogout(t, ctx, browser, databaseURL)

	// Session revocation also works after the browser loses its flow cookie.
	browser.login(email, newPassword)
	restarted := browser.session()
	browser.discardCookie(browserFlowCookieName(&config.Config{PublicURL: origin}))
	browser.request(http.MethodPost, "/auth/logout", nil, restarted.CsrfToken, http.StatusSeeOther)
	browser.request(http.MethodPost, "/auth/logout", nil, restarted.CsrfToken, http.StatusUnauthorized)
	browser.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusUnauthorized)
}
