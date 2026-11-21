package dns

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	connectorhost "github.com/izenadns/izena/internal/connector"
)

func TestPowerDNSRectifyUsesAdvertisedCapabilities(t *testing.T) {
	provider, err := connectorhost.OpenBundled("izena-connector-powerdns.wasm", connectorhost.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(t.Context())) })

	for _, test := range []struct {
		backend    string
		wantWrites int32
	}{
		{backend: "bind"},
		{backend: "gsqlite3", wantWrites: 1},
	} {
		t.Run(test.backend, func(t *testing.T) {
			var writes atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/zones/example.test.":
					_, _ = fmt.Fprint(w, `{"id":"example.test.","name":"example.test.","kind":"Native","rrsets":[]}`)
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/servers/localhost/config":
					_, _ = fmt.Fprintf(w, `[{"name":"launch","value":%q}]`, test.backend)
				case r.Method == http.MethodPut && r.URL.Path == "/api/v1/servers/localhost/zones/example.test./rectify":
					writes.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(upstream.Close)
			client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"base_url": upstream.URL}})
			if err != nil {
				t.Fatal(err)
			}
			service, err := newTestService(fakeServerReader{mutator: client}, Options{Authorizer: allowDNSAuthorizer{}})
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.RectifyZone(t.Context(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.test.")
			if test.wantWrites == 0 {
				if !errors.Is(err, ErrZoneUnsupported) {
					t.Fatalf("RectifyZone() = %v, want unsupported", err)
				}
			} else if err != nil || result.Status != "completed" {
				t.Fatalf("RectifyZone() = %+v, %v; want completed", result, err)
			}
			if got := writes.Load(); got != test.wantWrites {
				t.Fatalf("rectify write count = %d, want %d", got, test.wantWrites)
			}
		})
	}
}
