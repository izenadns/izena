//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"errors"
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
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/jobs"
	"github.com/izenadns/izena/internal/locking"
)

func expireDispatch(t *testing.T, f *environmentHTTPFixture, id uuid.UUID) {
	t.Helper()
	if _, err := f.auditDB.ExecContext(f.ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id IN (SELECT id FROM audit_events WHERE server_id = $1)", id); err != nil {
		t.Fatal(err)
	}
}

func startBackground(t *testing.T, f *environmentHTTPFixture, provider connector.Provider) {
	t.Helper()
	queue := jobs.New(f.pool, f.serverService, f.reports, jobs.Config{
		Providers: []string{provider.Describe().ID}, HealthTimeout: time.Second,
	})
	if err := queue.Start(f.ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		defer cancel()
		if err := queue.Close(ctx); err != nil {
			t.Error(err)
		}
	})
}

func (c *stubCensusTestClient) SetDNSSEC(context.Context, string, bool) error {
	c.provider.writes.Add(1)
	return nil
}

func (c *stubCensusTestClient) GetDNSSEC(context.Context, string) (connector.DNSSEC, error) {
	c.provider.mu.Lock()
	defer c.provider.mu.Unlock()
	if c.provider.readback {
		return connector.DNSSEC{Enabled: true}, nil
	}
	return connector.DNSSEC{}, connector.ErrUnavailable
}

func dispatchTarget(t *testing.T, f *environmentHTTPFixture, provider connector.Provider) (db.ServerRecord, string) {
	t.Helper()
	ctx, now := f.ctx, time.Now().UTC()
	env, err := f.pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pool.DeleteEnvironment(ctx, env.ID) })
	record, err := f.pool.CreateServer(ctx, db.ServerRecord{
		ID: uuid.New(), EnvironmentID: env.ID, Name: "primary", ProviderID: provider.Describe().ID,
		TargetKey: uuid.NewString(), CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now,
		LastTestStatus: new("passed"), LastTestCode: new("ok"), DiscoveredDaemonType: new("authoritative"), LastTestedAt: &now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pool.DeleteServer(ctx, env.ID, record.ID) })
	return record, "/api/v1/environments/" + env.ID.String() + "/servers/" + record.ID.String()
}

func TestMutationUnconfirmedReadbackDoesNotBlockAnotherEdit(t *testing.T) {
	provider := &stubCensusTestProvider{}
	f := newEnvironmentHTTPFixture(t, provider)
	server, base := dispatchTarget(t, f, provider)
	path := base + "/zones/example.test./dnssec"
	const body = `{"enabled":true}`
	first := f.do(http.MethodPut, path, body)
	if first.Code != http.StatusBadGateway || !strings.Contains(first.Body.String(), "dns_provider_outcome_unknown") || provider.writes.Load() != 1 {
		t.Fatalf("unconfirmed readback: status %d, sends %d", first.Code, provider.writes.Load())
	}
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND status = 'failed'", first.Header().Get(httpserver.RequestIDHeader)).Scan(&code); err != nil || code != "dns_provider_outcome_unknown" {
		t.Fatalf("first audit: %q, %v", code, err)
	}
	provider.mu.Lock()
	provider.readback = true
	provider.mu.Unlock()
	if res := f.do(http.MethodPut, base+"/zones/another.test./dnssec", body); res.Code != http.StatusOK || provider.writes.Load() != 2 {
		t.Fatalf("independent edit: status %d, sends %d", res.Code, provider.writes.Load())
	}
	var generation int
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT generation FROM server_work WHERE kind = 'inventory' AND server_id = $1 AND mutation_id IS NULL", server.ID).Scan(&generation); err != nil || generation != 3 {
		t.Fatalf("expected two inventory invalidations: %d %v", generation, err)
	}
}

func TestReadRequiresALiveSessionAtDelivery(t *testing.T) {
	for _, path := range []string{"/zones", "/capabilities"} {
		t.Run(path[1:], func(t *testing.T) {
			provider := &stubCensusTestProvider{}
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

func TestMutationChecksLiveOriginAndDeliversOnce(t *testing.T) {
	for _, scenario := range []string{"current", "expired", "audit_failure"} {
		t.Run(scenario, func(t *testing.T) {
			provider := &stubCensusTestProvider{readback: true}
			f := newEnvironmentHTTPFixture(t, provider)
			var failedWriter *audit.Writer
			switch scenario {
			case "expired":
				f.dnsAccess.before = func(ctx context.Context) error {
					if locking.MutationLockHeld(ctx) {
						return f.pool.DeleteUserSessions(ctx, f.adminPrincipal.ID)
					}
					return nil
				}
			case "audit_failure":
				writer, err := audit.NewWriter(auditFinalizeFailureStore{f.pool})
				if err != nil {
					t.Fatal(err)
				}
				failedWriter = writer
				f.dependencies.Zones, err = dns.NewService(f.serverService, dns.Options{
					Audit: writer, Dispatches: f.pool, ZoneGrantCleaner: f.authorization,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			f.serve()
			ctx := f.ctx
			server, base := dispatchTarget(t, f, provider)
			path := base + "/zones/example.test./dnssec"
			response := f.do(http.MethodPut, path, `{"enabled":true}`)
			wantWrites := int32(1)
			if scenario == "expired" {
				wantWrites = 0
				if response.Code != http.StatusUnauthorized {
					t.Fatalf("expired session accepted: %d", response.Code)
				}
				var failed, events int
				err := f.auditDB.QueryRowContext(ctx, "SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'failed') FROM audit_events WHERE request_id = $1", response.Header().Get(httpserver.RequestIDHeader)).Scan(&events, &failed)
				if err != nil || failed != 1 || events != 1 {
					t.Fatalf("expired audit %d/%d: %v", failed, events, err)
				}
			} else {
				if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"enabled":true`) {
					t.Fatalf("response: %d %s", response.Code, response.Body.String())
				}
				if scenario == "audit_failure" {
					var unfinished int
					err := f.auditDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events e JOIN server_work w ON e.server_id = w.server_id
						WHERE e.server_id = $1 AND e.status = 'started' AND w.kind = 'inventory' AND w.mutation_id = e.id`, server.ID).Scan(&unfinished)
					if err != nil || unfinished != 1 || failedWriter.FinalizationFailureCount() != 1 {
						t.Fatalf("missing audit failure or pending guard: %d, %v", unfinished, err)
					}
				} else {
					f.assertAuditEvent(response, audit.ActionDNSSECUpdate)
				}
			}
			if provider.writes.Load() != wantWrites {
				t.Fatalf("provider calls = %d, want %d", provider.writes.Load(), wantWrites)
			}

		})
	}
}

func TestIndividualRecords(t *testing.T) {
	provider := &individualRecordFixture{records: make(map[string]connector.IndividualRecord)}
	f := newEnvironmentHTTPFixture(t, provider)
	testIndividualRecordHTTP(t, f, provider)
}

func TestConcurrentZoneRefresh(t *testing.T) {
	entered, resume := make(chan struct{}), make(chan struct{})
	provider := &stubCensusTestProvider{onZone: func(ctx context.Context, z *connector.Zone) {
		if *z.Serial == 1 {
			close(entered)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		}
	}}
	f := newEnvironmentHTTPFixture(t, provider)
	_, base := dispatchTarget(t, f, provider)
	path := base + "/zones/example.test."
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.do(http.MethodGet, path, "") }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("first refresh never reached the provider")
	}
	second := f.do(http.MethodGet, path, "")
	close(resume)
	first := <-done
	if first.Code != http.StatusOK || second.Code != http.StatusServiceUnavailable || second.Header().Get("Retry-After") == "" || !strings.Contains(second.Body.String(), "zone_read_busy") || provider.reads.Load() != 1 {
		t.Fatalf("refreshes returned %d and %d with %d provider reads", first.Code, second.Code, provider.reads.Load())
	}
	connectorResponse(t, f.do(http.MethodGet, path, ""), http.StatusOK)
}

func TestZoneUnshareableBurst(t *testing.T) {
	provider := &stubCensusTestProvider{onZone: func(ctx context.Context, z *connector.Zone) {
		z.RecordInventoryIncomplete = true
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
		}
	}}
	f := newEnvironmentHTTPFixture(t, provider)
	_, base := dispatchTarget(t, f, provider)
	const readers = 12
	results := make(chan *httptest.ResponseRecorder, readers)
	for range readers {
		go func() { results <- f.cachedZone(f.adminPrincipal, base+"/zones/example.test.") }()
	}
	var delivered int64
	for range readers {
		res := <-results
		switch res.Code {
		case http.StatusOK:
			delivered++
		case http.StatusServiceUnavailable:
			if res.Header().Get("Retry-After") == "" || !strings.Contains(res.Body.String(), "zone_read_busy") {
				t.Error("missing retry guidance")
			}
		default:
			t.Errorf("unexpected response %d", res.Code)
		}
	}
	if delivered == 0 || delivered == readers || delivered != provider.reads.Load() {
		t.Fatalf("delivered %d partial responses from %d provider reads", delivered, provider.reads.Load())
	}
}

func TestZoneExpiresDuringSessionCheck(t *testing.T) {
	provider := &stubCensusTestProvider{}
	f := newEnvironmentHTTPFixture(t, provider)
	server, base := dispatchTarget(t, f, provider)
	path := base + "/zones/example.test."
	expire := func(ctx context.Context) error {
		if provider.reads.Load() == 0 {
			return nil // Initial access check, before the first provider read.
		}
		f.dnsAccess.before = nil
		res, err := f.auditDB.ExecContext(ctx, "UPDATE zone_cache SET expires_at = 0 WHERE server_id = $1 AND ciphertext IS NOT NULL", server.ID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Errorf("expected a warm zone read: %d, %v", n, err)
		}
		return nil
	}
	// Expire the original fill at delivery, then a hit on its replacement.
	for _, want := range []int64{2, 3} {
		f.dnsAccess.before = expire
		fresh := decodeResponse[api.Zone](t, connectorResponse(t, f.cachedZone(f.adminPrincipal, path), http.StatusOK))
		if f.dnsAccess.before != nil || fresh.Serial == nil || *fresh.Serial != want {
			t.Fatalf("expected replacement serial %d after expiry during session revalidation", want)
		}
	}
}

func TestMutationReloadsTheActiveBearer(t *testing.T) {
	provider := &stubCensusTestProvider{readback: true}
	f := newEnvironmentHTTPFixture(t, provider)
	actor := f.adminPrincipal
	actor.CredentialID = uuid.New()
	f.dependencies.Bearer = &testBearer{principal: actor}
	f.serve()
	record, base := dispatchTarget(t, f, provider)
	err := f.pool.CreateAPIToken(f.ctx, db.APITokenRecord{
		Status: db.APITokenActive, ID: actor.CredentialID, UserID: actor.ID, Name: "scoped", CreatedAt: time.Now(),
		Grants: []db.CredentialGrant{{EnvironmentID: record.EnvironmentID, ServerID: &record.ID, ZoneID: new("example.test."), Role: string(authz.RelationAdmin)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.pool.DeleteAPIToken(f.ctx, actor.CredentialID) }()
	send := func(zone string) int {
		req := httptest.NewRequestWithContext(f.ctx, http.MethodPut, "http://izena.test"+base+"/zones/"+zone+"/dnssec", strings.NewReader(`{"enabled":true}`))
		req.Header.Set("Authorization", "Bearer "+rand.Text())
		req.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		f.httpServer.Handler.ServeHTTP(reply, req)
		return reply.Code
	}
	if status := send("example.test."); status != http.StatusOK {
		t.Fatalf("allowed token: %d", status)
	}
	if status := send("hidden.test."); status != http.StatusForbidden {
		t.Fatalf("operation beyond token ceiling: %d", status)
	}
	f.dnsAccess.before = func(ctx context.Context) error {
		if locking.MutationLockHeld(ctx) {
			return f.pool.DeleteAPIToken(ctx, actor.CredentialID)
		}
		return nil
	}
	if status := send("example.test."); status != http.StatusForbidden || provider.writes.Load() != 1 {
		t.Fatalf("revoked token: status %d, provider sends %d", status, provider.writes.Load())
	}
}

func TestDatabaseStartupBoundsLockWait(t *testing.T) {
	url := db.PostgreSQLTestURL(t)
	peer := newEnvironmentHTTPFixture(t, &stubCensusTestProvider{})
	p, err := db.NewPool(url, config.DatabaseConfig{
		MaxConns: 3, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 500 * time.Millisecond, QueryTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(peer.ctx)
	if err := p.Start(peer.ctx); err != nil {
		t.Fatal(err)
	}
	d := migratedDatabase{Pool: p}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := peer.pool.Lock(ctx, func(context.Context) error {
		if err := d.Start(ctx); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			t.Fatalf("startup did not respect configured timeout: %v, parent %v", err, ctx.Err())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
