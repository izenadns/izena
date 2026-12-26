//go:build integration

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
)

func TestMissingConnectorDoesNotServeZoneData(t *testing.T) {
	f := newEnvironmentHTTPFixture(t)
	record, base := dispatchTarget(t, f, &stubDNS{})
	path := base + "/zones/example.test."
	apiResponse(t, f.cachedZone(f.adminPrincipal, path), http.StatusServiceUnavailable)
	res := f.do(http.MethodPut, path+"/dnssec", `{"enabled":true}`, dispatchCondition(t, f, record, "example.test."))
	if res.Code != http.StatusServiceUnavailable || !strings.Contains(res.Body.String(), "dns_not_dispatched") {
		t.Fatalf("missing connector: HTTP %d", res.Code)
	}
}

func TestUnconfirmedMutationBlocksOnlyAffectedZoneUntilDeadline(t *testing.T) {
	provider := &stubDNS{}
	f := newEnvironmentHTTPFixture(t, provider)

	server, base := dispatchTarget(t, f, provider)
	alias := server
	alias.ID, alias.Name = uuid.New(), "alias"
	alias, err := f.pool.CreateServer(f.ctx, alias)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pool.DeleteServer(f.ctx, alias.EnvironmentID, alias.ID) })
	path := base + "/zones/example.test./dnssec"
	const body = `{"enabled":true}`
	first := f.do(http.MethodPut, path, body, dispatchCondition(t, f, server, "example.test."))
	if first.Code != http.StatusBadGateway || !strings.Contains(first.Body.String(), "dns_provider_outcome_unknown") || provider.writes.Load() != 1 {
		t.Fatalf("unconfirmed readback: status %d, sends %d", first.Code, provider.writes.Load())
	}
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND status = 'failed'", first.Header().Get(httpserver.RequestIDHeader)).Scan(&code); err != nil || code != "dns_provider_outcome_unknown" {
		t.Fatalf("first audit: %q, %v", code, err)
	}
	provider.readback = true
	if res := f.do(http.MethodPut, path, body, dispatchCondition(t, f, server, "example.test.")); res.Code != http.StatusServiceUnavailable || provider.writes.Load() != 1 {
		t.Fatalf("unconfirmed zone mutation lost protection: status %d, sends %d", res.Code, provider.writes.Load())
	}
	aliasPath := strings.Replace(path, server.ID.String(), alias.ID.String(), 1)
	if res := f.do(http.MethodPut, aliasPath, body, dispatchCondition(t, f, alias, "example.test.")); res.Code != http.StatusServiceUnavailable || provider.writes.Load() != 1 {
		t.Fatalf("alias bypassed protection: status %d, sends %d", res.Code, provider.writes.Load())
	}
	before := provider.reads.Load()
	for range 2 {
		apiResponse(t, f.cachedZone(f.adminPrincipal, base+"/zones/example.test."), http.StatusOK)
	}
	if provider.reads.Load() != before+2 {
		t.Fatal("shared a result during an uncertain write")
	}
	if res := f.do(http.MethodPut, base+"/zones/another.test./dnssec", body, dispatchCondition(t, f, server, "another.test.")); res.Code != http.StatusOK || provider.writes.Load() != 2 {
		t.Fatalf("independent edit: status %d, sends %d", res.Code, provider.writes.Load())
	}
	var revision int
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT revision FROM server_work WHERE kind = 'inventory' AND server_id = $1", server.ID).Scan(&revision); err != nil || revision != 3 {
		t.Fatalf("expected two inventory invalidations: %d %v", revision, err)
	}
	expireDispatch(t, f, server.ID)
	res := f.do(http.MethodPut, path, body, dispatchCondition(t, f, server, "example.test."))
	if res.Code != http.StatusOK || provider.writes.Load() != 3 {
		t.Fatalf("affected zone did not recover after deadline: status %d, sends %d", res.Code, provider.writes.Load())
	}
	f.assertAuditEvent(res, audit.ActionDNSSECUpdate)
}

func TestReadRequiresALiveSessionAtDelivery(t *testing.T) {
	for _, path := range []string{"/zones", "/capabilities"} {
		t.Run(path[1:], func(t *testing.T) {
			provider := &stubDNS{}
			f := newEnvironmentHTTPFixture(t, provider)
			logout := func(ctx context.Context) error { return f.pool.DeleteUserSessions(ctx, f.adminPrincipal.ID) }
			provider.onList, provider.onCapabilities = logout, logout

			_, base := dispatchTarget(t, f, provider)
			res := f.do(http.MethodGet, base+path, "")
			if res.Code != http.StatusUnauthorized || strings.Contains(res.Body.String(), "example.test.") {
				t.Fatalf("read after logout: %d", res.Code)
			}
		})
	}
}

func TestLocalMutationRechecksSessionBeforeDispatch(t *testing.T) {
	provider := &stubDNS{readback: true}
	f := newEnvironmentHTTPFixture(t, provider)
	server, base := dispatchTarget(t, f, provider)
	f.dnsAccess.after = func(ctx context.Context) error {
		f.dnsAccess.after = nil
		return f.pool.DeleteUserSessions(ctx, f.adminPrincipal.ID)
	}
	res := f.do(http.MethodPut, base+"/zones/example.test./dnssec", `{"enabled":true}`, dispatchCondition(t, f, server, "example.test."))
	if res.Code != http.StatusUnauthorized || provider.writes.Load() != 0 {
		t.Fatalf("expired session: HTTP %d, sends %d", res.Code, provider.writes.Load())
	}
	var failed, events int
	err := f.auditDB.QueryRowContext(f.ctx, "SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'failed') FROM audit_events WHERE request_id = $1", res.Header().Get(httpserver.RequestIDHeader)).Scan(&events, &failed)
	if err != nil || failed != 1 || events != 1 {
		t.Fatalf("expired audit %d/%d: %v", failed, events, err)
	}
}

func TestLocalMutationKeepsKnownResultAndGuardAfterAuditFailure(t *testing.T) {
	provider := &stubDNS{readback: true}
	f := newEnvironmentHTTPFixture(t, provider)
	server, base := dispatchTarget(t, f, provider)
	t.Cleanup(func() { expireDispatch(t, f, server.ID) })
	writer, err := audit.NewWriter(auditFinalizeFailureStore{f.pool})
	if err != nil {
		t.Fatal(err)
	}
	f.zoneOptions.Audit = writer
	f.serve(t)
	res := f.do(http.MethodPut, base+"/zones/example.test./dnssec", `{"enabled":true}`, dispatchCondition(t, f, server, "example.test."))
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"enabled":true`) || provider.writes.Load() != 1 {
		t.Fatalf("confirmed change: HTTP %d, sends %d", res.Code, provider.writes.Load())
	}
	var unfinished int
	err = f.auditDB.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM audit_events e JOIN dns_dispatch_targets d ON e.id = d.id JOIN server_work w ON e.server_id = w.server_id
		WHERE e.server_id = $1 AND e.status = 'started' AND w.kind = 'inventory' AND w.revision = 2`, server.ID).Scan(&unfinished)
	if err != nil || unfinished != 1 || writer.FinalizationFailureCount() != 1 {
		t.Fatalf("missing audit failure or inventory invalidation: %d, %v", unfinished, err)
	}
}

func TestConcurrentZoneRefresh(t *testing.T) {
	for _, test := range []struct {
		name               string
		hold               int64
		force, alias, warm bool
	}{
		{name: "refresh is exclusive", hold: 1, force: true},
		{name: "ordinary fill joins the refresh", hold: 1},
		{name: "recovery after a lost cache hit joins the refresh", hold: 3, warm: true},
		{name: "recovery respects an alias refresh", hold: 2, alias: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			entered, resume := make(chan struct{}), make(chan struct{})
			provider := &stubDNS{}
			f := newEnvironmentHTTPFixture(t, provider)

			peer := peerFixture(t, f, provider)
			registration, base := dispatchTarget(t, f, provider)
			path := base + "/zones/example.test."
			if test.warm {
				apiResponse(t, f.cachedZone(f.adminPrincipal, path), http.StatusOK)
				f.dnsAccess.after = func(ctx context.Context) error {
					f.dnsAccess.after = nil
					return f.pool.InvalidateZoneReads(ctx, registration.ID, "")
				}
			}
			provider.onZone = func(ctx context.Context, z *connector.Zone) {
				if *z.Serial < test.hold {
					// A concurrent write retired the initial fill.
					if err := f.pool.InvalidateZoneReads(ctx, registration.ID, ""); err != nil {
						t.Error(err)
					}
				}
				if *z.Serial == test.hold {
					close(entered)
					select {
					case <-resume:
					case <-ctx.Done():
					}
				}
			}
			refresh := path
			if test.alias {
				alias := registration
				alias.ID, alias.Name = uuid.New(), "alias"
				if _, err := f.pool.CreateServer(f.ctx, alias); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.pool.DeleteServer(f.ctx, alias.EnvironmentID, alias.ID) })
				refresh = strings.Replace(path, registration.ID.String(), alias.ID.String(), 1)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				if !test.force {
					done <- f.cachedZone(f.adminPrincipal, path)
				} else {
					done <- f.do(http.MethodGet, path, "")
				}
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				close(resume)
				t.Fatal("read never reached the provider")
			}
			second := peer.do(http.MethodGet, refresh, "")
			close(resume)
			first := <-done
			if test.force {
				apiResponse(t, first, http.StatusOK)
				requireZoneBusy(t, second)
				if provider.reads.Load() != 1 {
					t.Fatal("second refresh reached the provider")
				}
				apiResponse(t, f.do(http.MethodGet, path, ""), http.StatusOK)
				return
			}
			reads := []*httptest.ResponseRecorder{second, f.cachedZone(f.adminPrincipal, refresh)}
			if test.alias {
				requireZoneBusy(t, first)
			} else {
				reads = append(reads, first)
			}
			for _, res := range reads {
				zone := decodeResponse[api.Zone](t, apiResponse(t, res, http.StatusOK))
				if zone.Serial == nil || *zone.Serial != test.hold+1 {
					t.Fatal("reader did not receive the refresh result")
				}
			}
			if got := provider.reads.Load(); got != test.hold+1 {
				t.Fatalf("expected %d provider reads, got %d", test.hold+1, got)
			}
		})
	}
}

func requireZoneBusy(t *testing.T, res *httptest.ResponseRecorder) {
	t.Helper()
	if res.Code != http.StatusServiceUnavailable || res.Header().Get("Retry-After") == "" || !strings.Contains(res.Body.String(), "zone_read_busy") {
		t.Fatalf("expected retry guidance for busy zone, got HTTP %d", res.Code)
	}
}

func TestZoneUnshareableBurst(t *testing.T) {
	provider := &stubDNS{onZone: func(_ context.Context, z *connector.Zone) {
		z.RecordInventoryIncomplete = true
	}}
	f := newEnvironmentHTTPFixture(t, provider)

	_, base := dispatchTarget(t, f, provider)
	const readers = 12
	results := make(chan *httptest.ResponseRecorder, readers)
	for range readers {
		go func() { results <- f.cachedZone(f.adminPrincipal, base+"/zones/example.test.") }()
	}
	// Individual requests may arrive after an earlier partial result was
	// retired. Each successful response must come from its own provider call.
	seen := make(map[int64]bool)
	for range readers {
		res := <-results
		switch res.Code {
		case http.StatusOK:
			zone := decodeResponse[api.Zone](t, res.Body.Bytes())
			if zone.RecordInventoryIncomplete == nil || !*zone.RecordInventoryIncomplete || zone.Serial == nil || seen[*zone.Serial] {
				t.Fatal("incomplete response was shared or lost its partial status")
			}
			seen[*zone.Serial] = true
		case http.StatusServiceUnavailable:
			requireZoneBusy(t, res)
		default:
			t.Errorf("unexpected response %d", res.Code)
		}
	}
	if len(seen) == 0 || int64(len(seen)) != provider.reads.Load() {
		t.Fatalf("delivered %d partial responses from %d provider reads", len(seen), provider.reads.Load())
	}
}

func TestZoneExpiresDuringSessionCheck(t *testing.T) {
	provider := &stubDNS{}
	f := newEnvironmentHTTPFixture(t, provider)
	server, base := dispatchTarget(t, f, provider)
	path := base + "/zones/example.test."
	expire := func(ctx context.Context) error {
		if provider.reads.Load() == 0 {
			return nil // Initial access check, before the first provider read.
		}
		f.dnsAccess.after = nil
		res, err := f.auditDB.ExecContext(ctx, "UPDATE zone_cache SET expires_at = 0 WHERE server_id = $1 AND (ciphertext IS NULL) = $2", server.ID, provider.reads.Load() == 1)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Errorf("expected a reservation before first delivery and a cache hit on the second: %d, %v", n, err)
		}
		return nil
	}
	// Expire the original fill at delivery, then a hit on its replacement.
	for _, want := range []int64{2, 3} {
		f.dnsAccess.after = expire
		fresh := decodeResponse[api.Zone](t, apiResponse(t, f.cachedZone(f.adminPrincipal, path), http.StatusOK))
		if f.dnsAccess.after != nil || fresh.Serial == nil || *fresh.Serial != want {
			t.Fatalf("expected replacement serial %d after expiry during session revalidation", want)
		}
	}

	// All callers have hit the same warm entry before it is retired.
	// Their rechecks must share one replacement, without a provider burst.
	const readers = 8
	arrived := make(chan struct{}, readers)
	resume := make(chan struct{})
	f.dnsAccess.after = func(ctx context.Context) error {
		select {
		case <-resume:
			return nil
		default:
			arrived <- struct{}{}
		}
		select {
		case <-resume:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	results := make(chan *httptest.ResponseRecorder, readers)
	for range readers {
		go func() { results <- f.cachedZone(f.adminPrincipal, path) }()
	}
	timeout := time.After(5 * time.Second)
	for range readers {
		select {
		case <-arrived:
		case <-timeout:
			close(resume)
			t.Fatal("readers did not reach delivery")
		}
	}
	err := f.pool.InvalidateZoneReads(f.ctx, server.ID, "")
	close(resume)
	if err != nil {
		t.Fatal(err)
	}
	for range readers {
		z := decodeResponse[api.Zone](t, apiResponse(t, <-results, http.StatusOK))
		if z.Serial == nil || *z.Serial != 4 {
			t.Fatal("readers did not share the fresh detail")
		}
	}
	if provider.reads.Load() != 4 {
		t.Fatal("retiring a hit triggered a provider burst")
	}

	// Deny delivery after the provider returned, before publication. The next
	// authorized reader must neither reuse it nor wait for its expiry.
	f.dnsAccess.after = func(context.Context) error {
		if provider.reads.Load() == 5 {
			return authz.ErrForbidden
		}
		return nil
	}
	apiResponse(t, f.do(http.MethodGet, path, ""), http.StatusForbidden)
	f.dnsAccess.after = nil
	next := decodeResponse[api.Zone](t, apiResponse(t, f.cachedZone(f.adminPrincipal, path), http.StatusOK))
	if next.Serial == nil || *next.Serial != 6 {
		t.Fatal("a rejected fill became reusable")
	}
}

func TestMutationReloadsTheActiveBearer(t *testing.T) {
	provider := &stubDNS{readback: true}
	f := newEnvironmentHTTPFixture(t, provider)

	record, base := dispatchTarget(t, f, provider)
	actor := f.scopedAdmin(t, db.CredentialGrant{EnvironmentID: record.EnvironmentID, ServerID: &record.ID, ZoneID: new("example.test."), Role: string(authz.RelationAdmin)})
	send := func(zone string) int {
		return f.doAs(actor, http.MethodPut, base+"/zones/"+zone+"/dnssec", `{"enabled":true}`, dispatchCondition(t, f, record, zone)).Code
	}
	if status := send("example.test."); status != http.StatusOK {
		t.Fatalf("allowed token: %d", status)
	}
	if status := send("hidden.test."); status != http.StatusForbidden {
		t.Fatalf("operation beyond token ceiling: %d", status)
	}
	f.dnsAccess.after = func(ctx context.Context) error {
		f.dnsAccess.after = nil
		return f.pool.DeleteAPIToken(ctx, actor.CredentialID)
	}
	if status := send("example.test."); status != http.StatusForbidden || provider.writes.Load() != 1 {
		t.Fatalf("revoked token: status %d, provider sends %d", status, provider.writes.Load())
	}
}
