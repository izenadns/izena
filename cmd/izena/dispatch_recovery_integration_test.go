//go:build integration

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"
)

type interruptedDeleteProvider struct {
	stubDNS
	exitAt string
	sends  atomic.Int32
}

func (p *interruptedDeleteProvider) Connect(connector.ConnectionConfig) (connector.Client, error) {
	return p, nil
}

func (c *interruptedDeleteProvider) GetZoneMetadata(_ context.Context, id string) (connector.ZoneMetadata, error) {
	if c.exitAt == "before" {
		runtime.Goexit()
	}
	return connector.ZoneMetadata{ID: id, Name: id, Kind: "Native", DeleteZone: true}, nil
}

func (c *interruptedDeleteProvider) DeleteZone(context.Context, string) error {
	c.sends.Add(1)
	if c.exitAt == "after" {
		runtime.Goexit()
	}
	return io.ErrUnexpectedEOF // Accepted by the provider, response lost.
}

func TestInterruptedDeleteCannotGrantTheOldZone(t *testing.T) {
	provider := &interruptedDeleteProvider{}
	f := newDNSHTTPFixture(t, provider)
	record, base := dispatchTarget(t, f, provider)
	t.Cleanup(func() { expireDispatch(t, f, record.ID) })
	res := f.do(http.MethodDelete, base+"/zones/example.test.", "", dispatchCondition(t, f, record, "example.test."))
	if res.Code != http.StatusBadGateway || !strings.Contains(res.Body.String(), "dns_provider_outcome_unknown") {
		t.Fatalf("unknown delete returned HTTP %d", res.Code)
	}
	body := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_items","targets":[{"parent":{"kind":"dns.server","id":%q},"item_id":"example.test."}]}`, f.member.ID, record.ID)
	res = f.do(http.MethodPost, "/api/v1/environments/"+record.EnvironmentID.String()+"/grants", body)
	if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "targets_changed") || provider.sends.Load() != 1 {
		t.Fatalf("grant during uncertain delete returned HTTP %d, sends=%d", res.Code, provider.sends.Load())
	}
}

// Stop the HTTP goroutine without a result, on either side of reservation.
// A peer sees the committed guard, never a request it can execute again.
func TestDeleteSenderExit(t *testing.T) {
	provider := &interruptedDeleteProvider{stubDNS: stubDNS{readback: true}}
	f := newDNSHTTPFixture(t, provider)
	peer := peerFixture(t, f, provider)
	record, base := dispatchTarget(t, f, provider)
	t.Cleanup(func() { expireDispatch(t, f, record.ID) })
	path := base + "/zones/example.test."
	version := dispatchCondition(t, f, record, "example.test.")
	for _, stage := range []string{"before", "after"} {
		provider.exitAt = stage
		done := make(chan struct{})
		go func() {
			defer close(done)
			res := f.do(http.MethodDelete, path, "", version)
			t.Errorf("expected sender to exit %s dispatch, got HTTP %d", stage, res.Code)
		}()
		<-done
		var started, protected int
		if err := peer.auditDB.QueryRowContext(peer.ctx, `SELECT COUNT(*),COUNT(d.id) FROM audit_events a LEFT JOIN dns_dispatch_targets d ON d.id=a.id
   WHERE a.parent_kind='dns.server' AND a.parent_id=$1 AND a.status='started'`, record.ID).Scan(&started, &protected); err != nil {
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
	provider.exitAt = ""
	var withdrawn bool
	if err := peer.auditDB.QueryRowContext(peer.ctx, "SELECT EXISTS (SELECT 1 FROM inventory_marks WHERE server_id=$1 AND withdrawn)", record.ID).Scan(&withdrawn); err != nil || !withdrawn {
		t.Fatalf("deletion reached provider without withdrawal: %v", err)
	}
	if res := peer.do(http.MethodDelete, path, "", version); res.Code != http.StatusServiceUnavailable || provider.sends.Load() != 1 {
		t.Fatalf("overlapping delete HTTP %d, sends=%d", res.Code, provider.sends.Load())
	}
	expireDispatch(t, f, record.ID)
	if res := peer.do(http.MethodPut, base+"/zones/another.test./dnssec", `{"enabled":true}`, dispatchCondition(t, peer, record, "another.test.")); res.Code != http.StatusOK || provider.writes.Load() != 1 || provider.sends.Load() != 1 {
		t.Fatalf("later HTTP %d, edits %d, deletes %d", res.Code, provider.writes.Load(), provider.sends.Load())
	}
}
