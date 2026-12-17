//go:build integration

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db/connection"
)

type interruptedDeleteProvider struct {
	*stubCensusTestProvider
	exitAt string
	sends  atomic.Int32
}

func (p *interruptedDeleteProvider) Connect(connector.ConnectionConfig) (connector.Client, error) {
	return &interruptedDeleteClient{&stubCensusTestClient{provider: p.stubCensusTestProvider}, p}, nil
}

type interruptedDeleteClient struct {
	*stubCensusTestClient
	control *interruptedDeleteProvider
}

func (c *interruptedDeleteClient) GetZoneMetadata(_ context.Context, id string) (connector.ZoneMetadata, error) {
	if c.control.exitAt == "before" {
		runtime.Goexit() // Authorized, before the one-way dispatch guard.
	}
	return connector.ZoneMetadata{ID: id, Name: id, Kind: "Native", DeleteZone: true}, nil
}

func (c *interruptedDeleteClient) DeleteZone(context.Context, string) error {
	c.control.sends.Add(1)
	if c.control.exitAt == "after" {
		runtime.Goexit()
	}
	return io.ErrUnexpectedEOF
}

func TestInterruptedDeleteCannotGrantTheOldZone(t *testing.T) {
	provider := &interruptedDeleteProvider{stubCensusTestProvider: &stubCensusTestProvider{}}
	f := newEnvironmentHTTPFixture(t, provider)
	record, base := dispatchTarget(t, f, provider)
	t.Cleanup(func() { expireDispatch(t, f, record.ID) })
	res := f.do(http.MethodDelete, base+"/zones/example.test.", "")
	if res.Code != http.StatusBadGateway || !strings.Contains(res.Body.String(), "dns_provider_outcome_unknown") {
		t.Fatalf("unknown delete returned HTTP %d", res.Code)
	}
	body := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":"example.test."}]}`, f.member.ID, record.ID)
	res = f.do(http.MethodPost, "/api/v1/environments/"+record.EnvironmentID.String()+"/grants", body)
	if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "zone_targets_changed") || provider.sends.Load() != 1 {
		t.Fatalf("grant during uncertain delete returned HTTP %d, sends=%d", res.Code, provider.sends.Load())
	}
}

// Stop the HTTP goroutine without a result, on either side of reservation.
// A peer sees the committed guard, never a request it can execute again.
func TestDeleteSenderExit(t *testing.T) {
	provider := &interruptedDeleteProvider{stubCensusTestProvider: &stubCensusTestProvider{readback: true}}
	f := newEnvironmentHTTPFixture(t, provider)
	peer := f
	location, err := connection.ParseURL(os.Getenv("IZENA_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Engine == connection.PostgreSQL {
		peer = newEnvironmentHTTPFixture(t, provider)
	}
	record, base := dispatchTarget(t, f, provider)
	t.Cleanup(func() { expireDispatch(t, f, record.ID) })
	path := base + "/zones/example.test."
	for _, stage := range []string{"before", "after"} {
		provider.exitAt = stage
		done := make(chan struct{})
		go func() {
			defer close(done)
			res := f.do(http.MethodDelete, path, "")
			t.Errorf("expected sender to exit %s dispatch, got HTTP %d", stage, res.Code)
		}()
		<-done
		var started, protected int
		if err := peer.auditDB.QueryRowContext(peer.ctx, `SELECT COUNT(*),COUNT(d.id) FROM audit_events a LEFT JOIN dns_dispatch_targets d ON d.id=a.id
   WHERE a.server_id=$1 AND a.status='started'`, record.ID).Scan(&started, &protected); err != nil {
			t.Fatal(err)
		}
		want := 0
		if stage == "after" {
			want = 1
		}
		if started != want+1 || protected != want || int(provider.sends.Load()) != want {
			t.Fatalf("%s: started=%d protected=%d sent=%d", stage, started, protected, provider.sends.Load())
		}
	}
}
