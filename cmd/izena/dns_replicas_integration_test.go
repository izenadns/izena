//go:build integration

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"

	"github.com/izenadns/izena/internal/api"
)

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

func prepareDNSReplica(t *testing.T, browser integrationBrowser, session api.Session, backend *atomic.Pointer[httputil.ReverseProxy], first *httputil.ReverseProxy) replicaChecks {
	t.Helper()
	env := decodeResponse[api.Environment](t, browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "DNS replica"}, session.CsrfToken, http.StatusCreated))
	base := "/api/v1/environments/" + env.Id.String()
	// The two-connection pool can hold one DNS write per replica.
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
		for _, current := range view.Inventory.Servers {
			if current.Id == server.Id {
				return current, view.Inventory.Zones.Dnssec
			}
		}
		t.Fatal("census lost the shared registration")
		return api.EnvironmentCensusServer{}, api.EnvironmentCensusDNSSEC{}
	}
	waitForUnsigned := func() api.EnvironmentCensusServer {
		t.Helper()
		for until := time.Now().Add(45 * time.Second); time.Now().Before(until); {
			current, counts := census()
			if current.ObservedAt != nil && counts.Unsigned == 1 && counts.Signed == 0 {
				return current
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("no fresh census for the shared registration")
		return api.EnvironmentCensusServer{}
	}
	initial := waitForUnsigned()

	var otherPath string
	var live api.Zone
	const dnssec = "/zones/zone-17/dnssec"
	joined := func(second *httputil.ReverseProxy) {
		if shared, counts := census(); shared.ObservedAt == nil || !shared.ObservedAt.Equal(*initial.ObservedAt) || counts.Unsigned != 1 {
			t.Fatal("joining replica did not reuse the existing report")
		}
		// Each provider read increments the serial. Switch origins without
		// restarting the browser session or giving either process a local fixture.
		detail := path + "/zones/zone-17"
		live = decodeResponse[api.Zone](t, browser.request(http.MethodGet, detail, nil, "", http.StatusOK))
		backend.Store(first)
		req := browser.newRequest(http.MethodGet, detail, "", "", nil)
		req.Header.Set("Izena-Allow-Cached", "true")
		res, err := browser.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var shared api.Zone
		if err := json.NewDecoder(res.Body).Decode(&shared); err != nil || live.Serial == nil || shared.Serial == nil || *shared.Serial != *live.Serial {
			t.Fatalf("zone read was not shared across replicas (HTTP %d): %v", res.StatusCode, err)
		}
		backend.Store(second)
		other := register("independent", secondWrite, firstWrite)
		otherPath = base + "/servers/" + other.Id.String()
		otherZone := decodeResponse[api.Zone](t, browser.request(http.MethodGet, otherPath+"/zones/zone-17", nil, "", http.StatusOK))
		if live.ZoneContext == nil || otherZone.ZoneContext == nil {
			t.Fatal("missing zone edit conditions")
		}
		versions := []string{*live.ZoneContext, *otherZone.ZoneContext}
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
			req.Header.Set("Izena-Expected-Version", versions[i])
			writes.Go(func() {
				res, err := browser.client.Do(req)
				if err != nil {
					t.Error("DNSSEC write failed")
					return
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusOK {
					t.Errorf("DNSSEC write returned HTTP %d", res.StatusCode)
				}
			})
		}
		writes.Wait()
		backend.Store(first)
		// A signing change leaves the listing eligible. The old signing
		// state must disappear immediately, even before the next refresh.
		if current, counts := census(); !current.ZonesRead || counts.Unsigned != 0 {
			t.Fatal("the first replica lost its listing or served pre-mutation DNSSEC state")
		}
		backend.Store(second)
	}
	surviving := func() {
		status := decodeResponse[api.DNSSEC](t, browser.request(http.MethodGet, path+dnssec, nil, "", http.StatusOK))
		if !status.Enabled {
			t.Fatal("surviving replica did not read the completed mutation")
		}
		browser.request(http.MethodDelete, otherPath, nil, session.CsrfToken, http.StatusNoContent)
		// Only the survivor can execute this edit and refresh its inventory.
		req := browser.newRequest(http.MethodPut, path+dnssec, "application/json", session.CsrfToken, strings.NewReader(`{"enabled":false}`))
		req.Header.Set("Izena-Expected-Version", *live.ZoneContext)
		disabled, err := browser.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = disabled.Body.Close()
		if disabled.StatusCode != http.StatusOK {
			t.Fatalf("surviving replica DNSSEC write returned HTTP %d", disabled.StatusCode)
		}
		waitForUnsigned()
		browser.request(http.MethodDelete, path, nil, session.CsrfToken, http.StatusNoContent)
		browser.request(http.MethodDelete, base, nil, session.CsrfToken, http.StatusNoContent)
	}
	return replicaChecks{joined: joined, surviving: surviving}
}
