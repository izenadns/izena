package connector

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
)

func TestHTTPBindingSupportsProviderDefinedHeadersAndRoutes(t *testing.T) {
	key := randomFixtureKey(t)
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
