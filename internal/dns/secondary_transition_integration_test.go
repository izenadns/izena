//go:build integration

package dns

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/pdns"
)

func TestExistingSecondaryKindPreservesPrimariesAndTransfers(t *testing.T) {
	primaryURL, secondaryURL := os.Getenv("IZENA_PDNS_PRIMARY_URL"), os.Getenv("IZENA_PDNS_SECONDARY_URL")
	key, primaryIP := os.Getenv("IZENA_PDNS_API_KEY"), os.Getenv("IZENA_PDNS_PRIMARY_IP")
	if primaryURL == "" || secondaryURL == "" || key == "" || primaryIP == "" {
		t.Fatal("primary/secondary PowerDNS fixture configuration is required")
	}
	primary, err := pdns.NewClient(pdns.Config{BaseURL: primaryURL, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := pdns.NewClient(pdns.Config{BaseURL: secondaryURL, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	name := "kind-" + uuid.NewString() + ".test."
	if _, err := primary.CreateZone(ctx, pdns.ZoneCreateInput{Name: name, Kind: "primary", Nameservers: []string{"ns1." + name}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = primary.DeleteZone(context.Background(), name) })
	if err := primary.ReplaceRRset(ctx, name, pdns.RRsetReplaceInput{Name: "www." + name, Type: "A", TTL: 300, Records: []pdns.Record{{Content: "192.0.2.42"}}}); err != nil {
		t.Fatal(err)
	}
	address := primaryIP + ":5353"
	if _, err := secondary.CreateZone(ctx, pdns.ZoneCreateInput{Name: name, Kind: "secondary", Masters: []string{address}}); err != nil {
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
	upstream, err := secondary.Do(ctx, http.MethodGet, []string{"zones", name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var zone struct {
		Masters []string `json:"masters"`
	}
	if err := json.Unmarshal(upstream.Body, &zone); err != nil {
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
