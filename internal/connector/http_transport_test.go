package connector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/requestcontext"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

func TestHTTPBindingSupportsProviderDefinedHeadersAndRoutes(t *testing.T) {
	key := randomFixtureKey()
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.EscapedPath() != "/tenant/inventory/account%2Fone" || r.URL.Query().Get("page") != "2" {
			t.Error("unexpected provider route")
		}
		if r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("Accept") != "application/xml" {
			t.Error("unexpected provider authentication or content negotiation")
		}
		w.Header().Set("Link", "</tenant/inventory?page=3>; rel=next")
		_, _ = w.Write([]byte("<zones/>"))
	}))
	t.Cleanup(upstream.Close)
	manifest := abi.Manifest{
		Description: connector.Description{ID: "fixture", Name: "Fixture", ConnectionFields: []connector.ConnectionField{
			{Key: "endpoint", URL: true},
			{Key: "token", Secret: true},
		}},
		HTTP: abi.HTTPBinding{
			URLSetting:  "endpoint",
			Credentials: []abi.HTTPHeaderCredential{{Header: "Authorization", SecretField: "token", Prefix: "Bearer "}},
		},
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatal(err)
	}
	pool := newTransportPool(HTTPOptions{Timeout: time.Second}, 2, 2)
	conn, err := pool.bind(manifest, connector.ConnectionConfig{
		Settings: map[string]string{"endpoint": upstream.URL + "/tenant", "token": key},
		Secrets:  map[string]string{"token": key},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := conn.settings["token"]; exists {
		t.Fatal("secret field reached the guest settings")
	}
	request := abi.HTTPRequest{
		Method: http.MethodGet, Parts: []string{"inventory", "account/one"}, Limit: 1024,
		Headers: http.Header{"Accept": {"application/xml"}}, Query: map[string][]string{"page": {"2"}},
	}
	result, err := conn.exchange(t.Context(), abi.ListZonesPage, request)
	if err != nil || string(result.Body) != "<zones/>" || !strings.Contains(result.Headers.Get("Link"), "page=3") {
		t.Fatal("HTTP bridge did not return the response")
	}
	request.Headers.Set("Authorization", "Bearer invalid")
	if _, err := conn.exchange(t.Context(), abi.ListZonesPage, request); !errors.Is(err, connector.ErrValidation) {
		t.Fatal("HTTP bridge accepted an override of a host credential")
	}
	request.Headers.Del("Authorization")
	request.Parts = []string{"inventory", "../escape"}
	if _, err := conn.exchange(t.Context(), abi.ListZonesPage, request); !errors.Is(err, connector.ErrInvalidServer) {
		t.Fatal("HTTP bridge accepted path traversal")
	}
	if calls := calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestConnectorRateLimit(t *testing.T) {
	const origin = "https://dns.test"
	manifest := abi.Manifest{
		Description: connector.Description{ID: "test", Name: "Test", ConnectionFields: []connector.ConnectionField{{Key: "endpoint", URL: true}}},
		HTTP:        abi.HTTPBinding{URLSetting: "endpoint"},
	}
	config := connector.ConnectionConfig{Settings: map[string]string{"endpoint": origin + "/api"}}
	check := func(limits providerlimit.Limits, interval time.Duration, burst int) {
		t.Helper()
		if err := validateManifest(manifest); err != nil {
			t.Fatal(err)
		}
		conn, err := newTransportPool(HTTPOptions{Limits: limits}, 1, 1).bind(manifest, config)
		if err != nil {
			t.Fatal(err)
		}
		if conn.interval != interval || conn.burst != burst {
			t.Fatalf("got %v burst %d, want %v burst %d", conn.interval, conn.burst, interval, burst)
		}
	}
	check(nil, 10*time.Millisecond, 20)
	manifest.HTTP.DefaultRateLimit = &abi.RateLimit{Rate: 5, Burst: 8}
	check(nil, 200*time.Millisecond, 8)
	limits := providerlimit.Limits{"*": {Rate: 4, Burst: 2}}
	check(limits, 250*time.Millisecond, 2)
	limits[origin] = providerlimit.Limit{Rate: 1, Burst: 1}
	check(limits, time.Second, 1)
	for _, invalid := range []abi.RateLimit{{Burst: 1}, {Rate: 1, Burst: 10001}} {
		manifest.HTTP.DefaultRateLimit = &invalid
		if !errors.Is(validateManifest(manifest), connector.ErrMalformed) {
			t.Errorf("accepted invalid connector default %+v", invalid)
		}
	}
}

func TestHTTPInvocationWriteBudget(t *testing.T) {
	call := &invocation{request: abi.Request{Operation: abi.GetZone}}
	request := abi.HTTPRequest{Method: http.MethodPatch, Limit: 1024}
	if allowedRequest(call, request) {
		t.Fatal("a read operation may send a mutation")
	}
	call.request.Operation = abi.ReplaceRRset
	if !allowedRequest(call, request) {
		t.Fatal("an authorized mutation cannot send a write")
	}
	call.wrote = true
	if allowedRequest(call, request) {
		t.Fatal("an invocation may send a second mutation")
	}
}

func TestTruncatedRejectionRetainsStatus(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer upstream.Close()
	pool := newTransportPool(HTTPOptions{Timeout: time.Second}, 1, 1)
	defer func() { _ = pool.Close(t.Context()) }()
	conn, err := pool.bind(abi.Manifest{HTTP: abi.HTTPBinding{URLSetting: "origin"}},
		connector.ConnectionConfig{Settings: map[string]string{"origin": upstream.URL}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.exchange(t.Context(), abi.GetZone, abi.HTTPRequest{Method: http.MethodGet, Limit: 1024})
	var failure *connector.Error
	if !errors.As(err, &failure) || failure.StatusCode != http.StatusForbidden {
		t.Fatalf("lost refusal status on interrupted body: %v", err)
	}
}

func TestSharedRoutePreservesLossDuringOptionalLookup(t *testing.T) {
	shared := requestcontext.WithSharedRoute(t.Context())
	lost := upstreamFailure(shared, context.DeadlineExceeded)
	call := invocation{}
	call.observeHTTP(t.Context(), lost, false)
	call.observeHTTP(shared, &connector.Error{Kind: connector.ErrUnavailable, Code: "unavailable", StatusCode: http.StatusBadGateway}, false)
	call.observeHTTP(shared, upstreamFailure(shared, context.Canceled), false)
	if call.transportLoss != nil {
		t.Fatal("standalone failure, refusal or cancellation caused shared failover")
	}
	call.observeHTTP(shared, lost, false)
	call.observeHTTP(shared, nil, false)
	if !errors.Is(call.resultError(nil), connector.ErrTimeout) {
		t.Fatal("optional timeout disappeared after a successful read")
	}
	call.wrote = true
	if err := call.resultError(&connector.Error{Kind: connector.ErrUnavailable, Code: "unconfirmed"}); !errors.Is(err, connector.ErrTimeout) {
		t.Fatalf("post-write disconnect lost: %v", err)
	}
	if err := call.resultError(nil); err != nil {
		t.Fatalf("confirmed write was reclassified: %v", err)
	}
	throttled := invocation{wrote: true}
	throttled.observeHTTP(shared, &providerlimit.Deferred{Upstream: true}, false)
	var failure *connector.Error
	if err := throttled.resultError(nil); !errors.Is(err, connector.ErrUnavailable) || !errors.As(err, &failure) || failure.Code != "readback_deferred" || !throttled.wrote {
		t.Fatalf("readback quota was mistaken for transport loss or a safe rejection: %v", err)
	}

}
