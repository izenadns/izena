//go:build integration

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/config"
)

const replicaOrigin = "IZENA_TEST_REPLICA_ORIGIN"

// Run the same application in a separate process, including its embedded
// Dex, OpenFGA, River workers and a fixture Wasm connector. Closing stdin drains it.
func startReplica(t *testing.T, ctx context.Context, origin string) (*httputil.ReverseProxy, func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, executable, "-test.run=^TestPostgreSQLReplicas$")
	child.Env = append(os.Environ(), replicaOrigin+"="+origin)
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
		if err := child.Wait(); err != nil {
			t.Errorf("replica exited: %v", err)
		}
	})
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

func replicaEndpoint(t *testing.T, entered, wait chan struct{}) string {
	var enabled atomic.Bool
	var reads atomic.Int64
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var result any
		switch r.URL.Path {
		case "/probe":
			result = connector.Profile{DaemonType: "Fixture DNS"}
		case "/capabilities":
			result = connector.ServerCapabilities{Provider: "fixture", RecordModel: connector.RecordModelRRsets}
		case "/list_zones_page":
			result = connector.Page[connector.ZoneMetadata]{Items: []connector.ZoneMetadata{
				{ID: "zone-17", Name: "example.test.", Kind: "hosted", DNSSEC: new(enabled.Load())},
			}}
		case "/get_zone":
			result = connector.Zone{ID: "zone-17", Name: "example.test.", Kind: "hosted",
				Serial: new(reads.Add(1)), Capabilities: &connector.ZoneCapabilities{RecordModel: connector.RecordModelRRsets}}
		case "/set_dnssec/zone-17":
			var requested *bool
			if r.Method != http.MethodPut || json.NewDecoder(r.Body).Decode(&requested) != nil || requested == nil {
				t.Error("expected a DNSSEC PUT with a boolean")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if enabled.Swap(*requested) == *requested {
				t.Error("duplicate or misdirected DNS mutation")
				w.WriteHeader(http.StatusConflict)
				return
			}
			if *requested {
				close(entered)
				select {
				case <-wait:
				case <-time.After(5 * time.Second):
					t.Error("independent provider writes did not overlap")
				}
			}
			result = struct{}{}
		case "/get_dnssec/zone-17":
			result = connector.DNSSEC{Enabled: enabled.Load()}
		default:
			t.Errorf("unexpected connector request: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, err := abi.Marshal(result)
		if err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(abi.Result{Value: raw})
	}))
	t.Cleanup(probe.Close)
	return probe.URL
}

func TestPostgreSQLReplicas(t *testing.T) {
	if origin := os.Getenv(replicaOrigin); origin != "" {
		address, stop := startTestApplication(t, "127.0.0.1:0", origin, fixtureConnectors(t))
		defer stop()
		fmt.Println(address)
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	databaseURL := os.Getenv("IZENA_TEST_REPLICA_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("replica test requires PostgreSQL")
	}
	const email = "replica-admin@example.test"
	password := rand.Text()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvDevMode, "true")
	t.Setenv(config.EnvDatabaseURL, databaseURL)
	t.Setenv(config.EnvDatabaseMaxConns, "2")
	t.Setenv(config.EnvEncryptionKeyFile, writeTestFile(t, base64.StdEncoding.EncodeToString(key)))
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "Replica administrator")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, writeTestFile(t, password))
	t.Setenv(config.EnvBootstrapEnvironmentName, "Default")

	var backend atomic.Pointer[httputil.ReverseProxy]
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backend.Load().ServeHTTP(w, r)
	}))
	defer front.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	first, stop := startReplica(t, ctx, front.URL)
	defer stop()
	t.Run("installation work key", func(t *testing.T) {
		testInstallationWorkKey(t, databaseURL, key)
	})

	backend.Store(first)
	browser := newIntegrationBrowser(t, front.URL)
	browser.login(email, password)
	session := browser.session()
	browser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": rand.Text()}, session.CsrfToken, http.StatusNoContent)
	session = browser.session()
	env := decodeResponse[api.Environment](t, browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "Replicated"}, session.CsrfToken, http.StatusCreated))
	base := "/api/v1/environments/" + env.Id.String()
	// Route one request to each process and require independent writes to overlap.
	firstWrite, secondWrite := make(chan struct{}), make(chan struct{})
	register := func(name string, entered, wait chan struct{}) api.Server {
		t.Helper()
		return decodeResponse[api.Server](t, browser.request(http.MethodPost, base+"/servers", api.ServerCreateRequest{
			Name: name, Connection: api.ServerConnectionConfiguration{Provider: "fixture",
				Settings: &map[string]string{"endpoint": replicaEndpoint(t, entered, wait)}},
		}, session.CsrfToken, http.StatusCreated))
	}
	server := register("shared", firstWrite, secondWrite)
	path := base + "/servers/" + server.Id.String()
	census := func() (api.EnvironmentCensusServer, api.EnvironmentCensusDNSSEC) {
		t.Helper()
		view := decodeResponse[api.EnvironmentCensus](t, browser.request(http.MethodGet, base+"/census", nil, "", http.StatusOK))
		for _, current := range view.Servers {
			if current.Id == server.Id {
				return current, view.Zones.Dnssec
			}
		}
		t.Fatal("census lost the shared registration")
		return api.EnvironmentCensusServer{}, api.EnvironmentCensusDNSSEC{}
	}
	waitForReport := func(after time.Time) api.EnvironmentCensusServer {
		t.Helper()
		for until := time.Now().Add(45 * time.Second); time.Now().Before(until); {
			current, counts := census()
			if current.ObservedAt != nil && current.ObservedAt.After(after) && counts.Unsigned == 1 && counts.Signed == 0 {
				return current
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("no fresh census for the shared registration")
		return api.EnvironmentCensusServer{}
	}
	initial := waitForReport(time.Time{})
	second, drain := startReplica(t, ctx, front.URL)
	defer drain()
	backend.Store(second)
	if browser.session().UserId != session.UserId {
		t.Fatal("browser session lost at handover")
	}
	if shared, counts := census(); shared.ObservedAt == nil || !shared.ObservedAt.Equal(*initial.ObservedAt) || counts.Unsigned != 1 {
		t.Fatal("joining replica did not reuse the existing report")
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
	// Each provider read increments the serial. Switch origins without
	// restarting the browser session or giving either process a local fixture.
	detail := path + "/zones/zone-17"
	live := decodeResponse[api.Zone](t, browser.request(http.MethodGet, detail, nil, "", http.StatusOK))
	backend.Store(first)
	req := browser.newRequest(http.MethodGet, detail, "", "", nil)
	req.Header.Set("Izena-Allow-Cached", "true")
	res, err := browser.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var shared api.Zone
	if err := json.NewDecoder(res.Body).Decode(&shared); err != nil || live.Serial == nil || shared.Serial == nil || *shared.Serial != *live.Serial {
		t.Fatalf("zone read was not shared across replicas (HTTP %d): %v", res.StatusCode, err)
	}
	backend.Store(second)
	other := register("independent", secondWrite, firstWrite)
	otherPath := base + "/servers/" + other.Id.String()
	const dnssec = "/zones/zone-17/dnssec"
	var writes sync.WaitGroup
	for i, target := range []string{path, otherPath} {
		if i == 1 {
			select {
			case <-firstWrite:
				backend.Store(first)
			case <-time.After(5 * time.Second):
				t.Fatal("first write never reached the connector")
			}
		}
		req := browser.newRequest(http.MethodPut, target+dnssec, "application/json", session.CsrfToken, strings.NewReader(`{"enabled":true}`))
		writes.Go(func() {
			res, err := browser.client.Do(req)
			if err != nil {
				t.Error("DNSSEC write failed")
				return
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Errorf("DNSSEC write returned HTTP %d", res.StatusCode)
			}
		})
	}
	writes.Wait()
	backend.Store(first)
	if current, _ := census(); current.ObservedAt != nil && !current.ObservedAt.After(*initial.ObservedAt) {
		t.Fatal("the first replica served the pre-mutation report")
	}
	backend.Store(second)
	stop()
	status := decodeResponse[api.DNSSEC](t, browser.request(http.MethodGet, path+dnssec, nil, "", http.StatusOK))
	if !status.Enabled {
		t.Fatal("surviving replica did not read the completed mutation")
	}
	browser.request(http.MethodDelete, otherPath, nil, session.CsrfToken, http.StatusNoContent)
	// Only the survivor can execute this edit and refresh its inventory.
	browser.request(http.MethodPut, path+dnssec, api.DNSSECPutRequest{Enabled: false}, session.CsrfToken, http.StatusOK)
	waitForReport(*initial.ObservedAt)
	browser.request(http.MethodDelete, path, nil, session.CsrfToken, http.StatusNoContent)
	browser.request(http.MethodDelete, base, nil, session.CsrfToken, http.StatusNoContent)
}
