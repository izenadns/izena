//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/connectortest"
	"github.com/izenadns/izena/internal/providerlimit"
)

func seedConnectorBinding(t *testing.T, database *sql.DB, id uuid.UUID, key, endpoint string) {
	t.Helper()
	settings, err := json.Marshal(map[string]string{"endpoint": endpoint})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(t.Context(), "UPDATE servers SET target_key = $1, settings = $2, invalid_binding = FALSE WHERE id = $3", key, string(settings), id); err != nil {
		t.Fatal(err)
	}
}

func fixtureConnectors(t *testing.T) connectorLoader {
	return func(options connectorhost.HTTPOptions) ([]*connectorhost.Provider, error) {
		return []*connectorhost.Provider{connectorhost.NewProvider(connectortest.Wasm(t), options)}, nil
	}
}

type connectorFixture struct {
	close            func()
	url              string
	calls            atomic.Int32
	featureUses      atomic.Int32
	incomplete       atomic.Bool
	failDelete       atomic.Bool
	failCreateReply  atomic.Bool
	throttleReadback atomic.Bool
	replacements     atomic.Int32
	wantToken        atomic.Pointer[string]
}

// This loopback endpoint speaks the test reactor's operations. IDs deliberately
// differ from zone names so access and audit checks cannot interchange them.
func newConnectorFixture(t *testing.T) *connectorFixture {
	t.Helper()
	f := &connectorFixture{}
	var mu sync.Mutex
	zones := map[string]connector.Zone{
		"zone-1": {ID: "zone-1", Name: "example.test.", Kind: "hosted", DNSSEC: new(false), RRsets: []connector.RRset{}},
		"zone-2": {ID: "zone-2", Name: "sibling.test.", Kind: "hosted", DNSSEC: new(false)},
	}
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		op, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if op == "get_zone" {
			id = r.URL.Query().Get("id")
		}
		zone, ok := zones[id]
		fail := func(err error) { _ = json.NewEncoder(w).Encode(abi.Result{Error: abi.EncodeFailure(err)}) }
		if !ok && (id != "" || op == "get_zone" || op == "get_dnssec") {
			fail(connector.ErrNotFound)
			return
		}
		metadata := func(z connector.Zone) connector.ZoneMetadata {
			return connector.ZoneMetadata{ID: z.ID, Name: z.Name, Kind: z.Kind, DNSSEC: z.DNSSEC, DeleteZone: true}
		}
		var result any
		switch op {
		case "probe":
			if token := f.wantToken.Load(); token != nil && r.Header.Get("Authorization") != "Bearer "+*token {
				t.Error("probe used the wrong credential")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			result = connector.Profile{DaemonType: "Fixture"}
		case "capabilities":
			result = connector.ServerCapabilities{
				Provider: "fixture", RecordModel: connector.RecordModelRRsets, CustomRecordTypes: true,
				ZoneKinds: []connector.ZoneKindOption{{ID: "hosted", Label: "Hosted"}},
			}
		case "list_zones_page":
			var page connector.Page[connector.ZoneMetadata]
			for _, z := range zones {
				page.Items = append(page.Items, metadata(z))
			}
			result = page
		case "check_zone_exists":
		case "get_zone_metadata":
			result = metadata(zone)
		case "get_zone":
			zone.RecordInventoryIncomplete = f.incomplete.Load()
			zone.Capabilities = &connector.ZoneCapabilities{
				RecordModel: connector.RecordModelRRsets, ViewSOA: true, DeleteZone: true, WriteRRsets: true,
				RecordTypes: []string{"A", "TXT"}, CustomRecordTypes: true,
				DNSSEC: connector.DNSSECCapabilities{Inspect: true},
			}
			if *zone.DNSSEC {
				zone.DNSSECDetails = &connector.DNSSEC{Enabled: true}
				zone.PublishedRRsets = []connector.PublishedRRset{{Name: zone.Name, Type: "DNSKEY", Records: []string{"257 3 13 fixture"}}}
			}
			const flags = `{"enabled":true}`
			if r.URL.Query().Get("features") == flags {
				f.featureUses.Add(1)
			}
			result = abi.ZoneDetail{Zone: zone, BackendFeatures: json.RawMessage(flags)}
		case "set_dnssec":
			if err := json.NewDecoder(r.Body).Decode(&zone.DNSSEC); err != nil {
				t.Error(err)
				return
			}
			zones[id] = zone
		case "get_dnssec":
			result = connector.DNSSEC{Enabled: *zone.DNSSEC, Active: new(false)}
		case "create_zone":
			var input connector.ZoneCreateInput
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				t.Error(err)
				return
			}
			if !slices.Equal(input.Settings["locations"], []string{"east", "west"}) {
				t.Error("zone creation lost its multi-value setting")
			}
			if _, exists := zones["created"]; exists {
				fail(connector.ErrConflict)
				return
			}
			created := connector.Zone{ID: "created", Name: input.Name, Kind: input.Kind, DNSSEC: new(false), RRsets: []connector.RRset{}}
			zones[created.ID] = created
			if f.failCreateReply.Swap(false) {
				fail(connector.ErrUnavailable)
				return
			}
			result = created
		case "update_zone":
			var input connector.ZoneUpdateInput
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				t.Error(err)
				return
			}
			if input.Kind == "unsupported" {
				fail(&connector.Error{Kind: connector.ErrUnsupported, Detail: "fixture requires additional settings"})
				return
			}
			previous := metadata(zone)
			zone.Kind = input.Kind
			zones[id] = zone
			result = connector.ZoneUpdateResult{Attempted: true, Previous: &previous}
		case "delete_zone":
			if f.failDelete.Swap(false) {
				fail(connector.ErrUnavailable)
				return
			}
			delete(zones, id)
		case "replace_rrset", "get_rrset", "delete_rrset":
			var set connector.RRset
			if op == "replace_rrset" {
				if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
					t.Error(err)
					return
				}
			} else {
				set.Name, set.Type = r.URL.Query().Get("name"), r.URL.Query().Get("type")
			}
			index := slices.IndexFunc(zone.RRsets, func(s connector.RRset) bool { return s.Name == set.Name && s.Type == set.Type })
			if op == "get_rrset" {
				if f.throttleReadback.Swap(false) {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				if index < 0 {
					fail(connector.ErrNotFound)
					return
				}
				result = zone.RRsets[index]
				break
			}
			if index >= 0 {
				zone.RRsets = slices.Delete(zone.RRsets, index, index+1)
			}
			if op == "replace_rrset" {
				f.replacements.Add(1)
				zone.RRsets = append(zone.RRsets, set)
			}
			zones[id] = zone
		default:
			t.Errorf("unexpected connector request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		var reply abi.Result
		if result != nil {
			var err error
			reply.Value, err = abi.Marshal(result)
			if err != nil {
				t.Error(err)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	t.Cleanup(endpoint.Close)
	f.url = endpoint.URL
	f.close = endpoint.Close
	return f
}

func connectorHTTPFixture(t *testing.T) (*dnsHTTPFixture, *connectorFixture, api.Environment, *connectorhost.Provider) {
	t.Helper()
	return connectorHTTPFixtureWithBudget(t, nil)
}

// Allow metadata to consume the first credit. Refuse either the check before
// grant removal or the actual debit immediately before the delete.
type fixtureBudget struct {
	providerlimit.Store
	refuseCheck, refuseDebit atomic.Int32
}

func (b *fixtureBudget) ProviderDelay(ctx context.Context, key string, interval time.Duration, burst int) (time.Duration, bool, error) {
	if b.refuseCheck.Add(-1) == 0 {
		return time.Minute, true, nil
	}
	return b.Store.ProviderDelay(ctx, key, interval, burst)
}

func (b *fixtureBudget) AdmitProvider(ctx context.Context, key string, interval time.Duration, burst int) (time.Duration, bool, error) {
	if b.refuseDebit.Add(-1) == 0 {
		return time.Minute, true, nil
	}
	return b.Store.AdmitProvider(ctx, key, interval, burst)
}

func connectorHTTPFixtureWithBudget(t *testing.T, budget *fixtureBudget) (*dnsHTTPFixture, *connectorFixture, api.Environment, *connectorhost.Provider) {
	t.Helper()
	upstream := newConnectorFixture(t)
	options := connectorhost.HTTPOptions{}
	if budget != nil {
		options.Admission = budget
		options.Limits = providerlimit.Limits{"*": {Rate: 100, Burst: 100}}
	}
	provider := connectorhost.NewProvider(connectortest.Wasm(t), options)
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(t.Context())) })
	f := newDNSHTTPFixture(t, provider)
	if budget != nil {
		budget.Store = f.pool
	}

	env := decodeResponse[api.Environment](t, apiResponse(t, f.do(http.MethodPost, "/api/v1/environments", `{"name":"Connector access"}`), http.StatusCreated))
	t.Cleanup(func() {
		apiResponse(t, f.do(http.MethodDelete, "/api/v1/environments/"+env.Id.String(), ""), http.StatusNoContent)
	})
	return f, upstream, env, provider
}

func registerConnector(t *testing.T, f *dnsHTTPFixture, servers, name, endpoint string) api.Server {
	t.Helper()
	response := f.do(http.MethodPost, servers, registrationBody(name, endpoint, rand.Text()))
	registered := decodeResponse[api.Server](t, apiResponse(t, response, http.StatusCreated))
	t.Cleanup(func() {
		apiResponse(t, f.do(http.MethodDelete, servers+"/"+registered.Id.String(), ""), http.StatusNoContent)
	})
	return registered
}

func registrationBody(name, endpoint, token string) string {
	return fmt.Sprintf(`{"name":%q,"connection":{"provider":"fixture","settings":{"endpoint":%q},"secrets":{"token":%q}}}`, name, endpoint, token)
}

func zoneEditCondition(t *testing.T, f *dnsHTTPFixture, path string) string {
	t.Helper()
	detail := decodeResponse[api.Zone](t, apiResponse(t, f.do(http.MethodGet, path, ""), http.StatusOK))
	if detail.ZoneContext == nil || *detail.ZoneContext == "" {
		t.Fatal("missing zone edit condition")
	}
	return *detail.ZoneContext
}
