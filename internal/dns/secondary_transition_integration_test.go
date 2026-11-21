//go:build integration && powerdns

package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	connectorhost "github.com/izenadns/izena/internal/connector"
)

func TestPowerDNSSecondaryKindPreservesPrimariesAndTransfers(t *testing.T) {
	primaryURL, secondaryURL := os.Getenv("IZENA_PDNS_PRIMARY_URL"), os.Getenv("IZENA_PDNS_SECONDARY_URL")
	key, primaryIP := os.Getenv("IZENA_PDNS_API_KEY"), os.Getenv("IZENA_PDNS_PRIMARY_IP")
	if primaryURL == "" || secondaryURL == "" || key == "" || primaryIP == "" {
		t.Fatal("primary/secondary PowerDNS fixture configuration is required")
	}
	provider, err := connectorhost.OpenBundled("izena-connector-powerdns.wasm", connectorhost.HTTPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(t.Context())) })
	primary, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"base_url": primaryURL}, Secrets: map[string]string{"api_key": key}})
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"base_url": secondaryURL}, Secrets: map[string]string{"api_key": key}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	name := "kind-" + uuid.NewString() + ".test."
	if _, err := primary.CreateZone(ctx, connector.ZoneCreateInput{Name: name, Kind: "primary", Settings: map[string][]string{"nameservers": {"ns1." + name}}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.DeleteZone(context.Background(), name) })
	if err := primary.ReplaceRRset(ctx, name, connector.RRsetReplaceInput{Name: "www." + name, Type: "A", TTL: 300, Records: []connector.Record{{Content: "192.0.2.42"}}}); err != nil {
		t.Fatal(err)
	}
	address := primaryIP + ":5353"
	if _, err := secondary.CreateZone(ctx, connector.ZoneCreateInput{Name: name, Kind: "secondary", Settings: map[string][]string{"transfer_primaries": {address}}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = secondary.DeleteZone(context.Background(), name) })
	service, err := newTestService(fakeServerReader{mutator: secondary}, Options{Authorizer: allowDNSAuthorizer{}})
	if err != nil {
		t.Fatal(err)
	}
	kind := "secondary"
	actor, environmentID, serverID := authz.User(uuid.NewString()), uuid.New(), uuid.New()
	if _, err := service.UpdateZone(ctx, actor, environmentID, serverID, name, ZoneUpdateInput{Kind: kind}); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, secondaryURL+"/api/v1/servers/localhost/zones/"+url.PathEscape(name), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-API-Key", key)
	httpClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	upstream, err := httpClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Body.Close() }()
	if upstream.StatusCode != http.StatusOK {
		t.Fatalf("fixture read status = %d", upstream.StatusCode)
	}
	var zone struct {
		Masters []string `json:"masters"`
	}
	if err := json.NewDecoder(upstream.Body).Decode(&zone); err != nil {
		t.Fatal(err)
	}
	if len(zone.Masters) != 1 || zone.Masters[0] != address {
		t.Fatal("existing secondary lost its transfer primary")
	}
	if _, err := service.AxfrZone(ctx, actor, environmentID, serverID, name); err != nil {
		t.Fatal(err)
	}
	for {
		current, err := secondary.GetZone(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, rrset := range current.RRsets {
			if rrset.Name == "www."+name && len(rrset.Records) == 1 && rrset.Records[0].Content == "192.0.2.42" {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("secondary did not receive the primary RRset after AXFR")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
