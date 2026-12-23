//go:build integration

package main

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/server"
)

func TestConnectorZoneDeletionAcrossRegistrations(t *testing.T) {
	budget := &fixtureBudget{}
	f, upstream, env, provider := routedConnectorWithBudget(t, budget)
	base := "/api/v1/environments/" + env.Id.String() + "/servers"
	register := func(name, endpoint string) db.ServerRecord {
		t.Helper()
		saved := registerConnector(t, f, base, name, endpoint)
		row, err := f.pool.ServerByID(f.ctx, saved.Id)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	primary := register("First", upstream.url)
	alias := register("Alias", upstream.url+"/")
	if primary.TargetKey != alias.TargetKey {
		t.Fatal("registration discarded the connector's shared target key")
	}
	registry, err := server.NewRegistry(provider)
	if err != nil {
		t.Fatal(err)
	}
	// Some older registrations have a current target key but stale settings.
	legacy := upstream.url + "/"
	for _, key := range []string{legacy, primary.TargetKey} {
		if err := f.pool.UpdateServerBindings(f.ctx, map[uuid.UUID]db.ServerBinding{alias.ID: {TargetKey: key, Settings: map[string]string{"endpoint": legacy}}}); err != nil {
			t.Fatal(err)
		}
		saved, err := f.pool.ServerByID(f.ctx, alias.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.RefreshBindings(f.ctx, f.pool); err != nil {
			t.Fatal(err)
		}
		refreshed, err := f.pool.ServerByID(f.ctx, alias.ID)
		if err != nil || refreshed.TargetKey != primary.TargetKey || !maps.Equal(refreshed.Settings, primary.Settings) || !refreshed.ConfigurationUpdatedAt.After(saved.ConfigurationUpdatedAt) {
			t.Fatal("binding refresh did not persist settings and target key together")
		}
	}
	member := authz.User(f.member.ID)
	for _, id := range []string{"zone-1", "zone-2"} {
		targets := []authz.ZoneTarget{{ServerID: primary.ID, ZoneID: id}, {ServerID: alias.ID, ZoneID: id}}
		if err := f.authorization.ChangeEnvironmentGrant(f.ctx, member, "", authz.RelationOperator, env.Id, nil, targets); err != nil {
			t.Fatal(err)
		}
		path := base + "/" + primary.ID.String() + "/zones/" + id
		other := base + "/" + alias.ID.String() + "/zones/" + id
		connectorResponse(t, f.doAs(member, http.MethodGet, other, ""), 200)
		if id == "zone-1" {
			for _, afterCleanup := range []bool{false, true} {
				if afterCleanup {
					budget.refuseDebit.Store(2)
				} else {
					budget.refuseCheck.Store(2)
				}
				before := upstream.calls.Load()
				res := f.do(http.MethodDelete, path, "")
				problem := decodeResponse[api.Problem](t, connectorResponse(t, res, 503))
				if upstream.calls.Load() != before+1 || problem.Code != "provider_busy" || res.Header().Get("Retry-After") == "" ||
					(problem.ZoneGrantsRemoved != nil && *problem.ZoneGrantsRemoved) != afterCleanup {
					t.Fatalf("incorrect deferred deletion after cleanup=%t: %s", afterCleanup, problem.Code)
				}
				revisions, err := f.pool.InventoryRevisions(f.ctx, []uuid.UUID{primary.ID, alias.ID})
				if err != nil || len(revisions) != 2 || revisions[primary.ID].Suppressed || revisions[alias.ID].Suppressed {
					t.Fatalf("deferred deletion left inventory suppressed: %v, %v", revisions, err)
				}
				var code string
				if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND status = 'failed'", res.Header().Get(httpserver.RequestIDHeader)).Scan(&code); err != nil || code != problem.Code {
					t.Fatalf("deletion audit: %s, %v", code, err)
				}
				status := 200
				if afterCleanup {
					status = 403
				}
				connectorResponse(t, f.doAs(member, http.MethodGet, other, ""), status)
			}
		} else {
			upstream.failDelete.Store(true)
			failure := decodeResponse[api.Problem](t, connectorResponse(t, f.do(http.MethodDelete, path, ""), 502))
			if failure.ZoneGrantsRemoved == nil || !*failure.ZoneGrantsRemoved || failure.Code != "dns_provider_outcome_unknown" {
				t.Fatal("uncertain deletion lost its grant cleanup warning or outcome")
			}
			connectorResponse(t, f.doAs(member, http.MethodGet, path, ""), 403)
			connectorResponse(t, f.doAs(member, http.MethodGet, other, ""), 403)
			connectorResponse(t, f.do(http.MethodGet, other, ""), 200)
		}
		deleted := f.do(http.MethodDelete, path, "")
		connectorResponse(t, deleted, 204)
		f.assertAuditEvent(deleted, audit.ActionZoneDelete)
		connectorResponse(t, f.do(http.MethodGet, other, ""), 404)
		if grants, err := f.authorization.ReadEnvironmentGrants(f.ctx, env.Id, member); err != nil || len(grants) != 0 {
			t.Fatal("deleted zone retained a grant on an alias")
		}
	}
}

func TestConnectorZoneMutations(t *testing.T) {
	f, upstream, env, _ := routedConnector(t)
	servers := "/api/v1/environments/" + env.Id.String() + "/servers"
	registered := registerConnector(t, f, servers, "Registered", upstream.url)
	zones := servers + "/" + registered.Id.String() + "/zones"
	connectorResponse(t, f.do("PUT", zones+"/zone-2/dnssec", `{"enabled":true}`), 200)
	list := decodeResponse[api.ZonePage](t, connectorResponse(t, f.do("GET", zones, ""), 200))
	signing := map[string]*bool{}
	for _, z := range list.Items {
		signing[z.Id] = z.Dnssec
	}
	if signing["zone-1"] == nil || *signing["zone-1"] || signing["zone-2"] == nil || !*signing["zone-2"] {
		t.Fatal("zone list lost the signing state")
	}
	signed := decodeResponse[api.Zone](t, connectorResponse(t, f.do("GET", zones+"/zone-2", ""), 200))
	if signed.DnssecDetails == nil || !signed.DnssecDetails.Enabled || signed.PublishedRrsets == nil || !slices.ContainsFunc(*signed.PublishedRrsets, func(s api.PublishedRRset) bool {
		return s.Name == "sibling.test." && s.Type == "DNSKEY" && len(s.Records) > 0
	}) {
		t.Fatal("signed zone lost its published DNSKEY")
	}
	const body = `{"name":"new.test.","kind":"hosted","settings":{"locations":["east","west"]}}`
	response := f.do("POST", zones, body)
	created := decodeResponse[api.Zone](t, connectorResponse(t, response, 201))
	if created.Id != "created" || created.Name != "new.test." || created.Kind != "hosted" {
		t.Fatal("zone creation lost its opaque ID or metadata")
	}
	f.assertAuditEvent(response, audit.ActionZoneCreate)
	var count int
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT count(*) FROM audit_events WHERE server_id = $1 AND action = $2 AND resource_id = $3 AND zone_id = $4", registered.Id, audit.ActionZoneCreate, created.Name, created.Id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one creation audit with the requested name and returned zone ID, got %d: %v", count, err)
	}
	connectorResponse(t, f.do("POST", zones, body), 409)
	path := zones + "/" + created.Id
	rejected := f.do("PATCH", path, `{"kind":"unsupported"}`)
	if !strings.Contains(string(connectorResponse(t, rejected, 422)), "requires additional settings") {
		t.Fatal("lost the connector's sanitized rejection")
	}
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND action = $2 AND status = 'failed'", rejected.Header().Get(httpserver.RequestIDHeader), audit.ActionZoneUpdate).Scan(&code); err != nil || code != "dns_provider_unsupported" {
		t.Fatalf("unsupported edit audit: %s, %v", code, err)
	}
	response = f.do("PATCH", path, `{"kind":"managed"}`)
	updated := decodeResponse[api.Zone](t, connectorResponse(t, response, 200))
	if updated.Kind != "managed" {
		t.Fatal("edit did not return the updated kind")
	}
	f.assertAuditEvent(response, audit.ActionZoneUpdate)
	const first = `{"name":"www.new.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"},{"content":"192.0.2.2"}],"comments":[]}`
	const neighbor = `{"name":"txt.new.test.","type":"TXT","ttl":300,"records":[{"content":"neighbor"}],"comments":[]}`
	const replace = `{"name":"www.new.test.","type":"A","ttl":120,"records":[{"content":"192.0.2.2"}],"comments":[]}`
	read := func() api.Zone {
		t.Helper()
		return decodeResponse[api.Zone](t, connectorResponse(t, f.do("GET", path, ""), 200))
	}
	detail := read()
	if detail.ZoneContext == nil {
		t.Fatal("missing zone context")
	}
	create := "create." + *detail.ZoneContext
	sets := path + "/rrsets"
	connectorResponse(t, f.do("PUT", sets, first), 428)
	connectorResponse(t, f.do("PUT", sets, first, "invalid"), 400)
	save := func(input, condition string) string {
		t.Helper()
		res := f.do("PUT", sets, input, condition)
		set := decodeResponse[api.RRset](t, connectorResponse(t, res, 200))
		f.assertAuditEvent(res, audit.ActionRRsetReplace)
		if set.ResourceVersion == nil {
			t.Fatal("missing set version")
		}
		return *set.ResourceVersion
	}
	original := save(first, create)
	save(neighbor, create)
	connectorResponse(t, f.do("PUT", sets, replace, create), 412)
	base := read().Rrsets
	index := slices.IndexFunc(base, func(s api.RRset) bool { return s.Type == "A" })
	if index < 0 || base[index].ResourceVersion == nil || *base[index].ResourceVersion != original {
		t.Fatal("detail and write returned different versions")
	}
	raw, err := json.Marshal(base[index])
	if err != nil {
		t.Fatal(err)
	}
	patch := func(from, to string) string {
		return `{"base":` + string(raw) + `,"changes":[{"original":{"content":"192.0.2.` + from + `"},"replacement":{"content":"192.0.2.` + to + `"}}]}`
	}
	calls := upstream.calls.Load()
	connectorResponse(t, f.do("PATCH", sets, `{"base":`+string(raw)+`,"changes":[{}]}`, original), 400)
	altered := strings.Replace(patch("1", "3"), "192.0.2.1", "192.0.2.9", 1)
	connectorResponse(t, f.do("PATCH", sets, altered, original), 412)
	if upstream.calls.Load() != calls {
		t.Fatal("invalid changes or a modified base reached the provider")
	}
	connectorResponse(t, f.do("PATCH", sets, patch("1", "3"), original), 200)
	connectorResponse(t, f.do("PATCH", sets, patch("1", "4"), original), 409)
	connectorResponse(t, f.do("PUT", sets, replace, original), 412)
	merged := decodeResponse[api.RRset](t, connectorResponse(t, f.do("PATCH", sets, patch("2", "4"), original), 200))
	if len(merged.Records) != 2 || !slices.ContainsFunc(merged.Records, func(r api.RRsetRecord) bool { return r.Content == "192.0.2.3" }) ||
		!slices.ContainsFunc(merged.Records, func(r api.RRsetRecord) bool { return r.Content == "192.0.2.4" }) {
		t.Fatalf("independent member edits lost: %v", merged)
	}
	version := save(replace, *merged.ResourceVersion)
	current := read()
	if len(current.Rrsets) != 2 || !slices.ContainsFunc(current.Rrsets, func(s api.RRset) bool {
		return s.Name == "www.new.test." && s.Type == "A" && s.Ttl == 120 && len(s.Records) == 1 && s.Records[0].Content == "192.0.2.2"
	}) {
		t.Fatal("whole-RRset replacement did not preserve the new value and neighbor")
	}
	const rrDelete = "/rrsets?name=www.new.test.&type=A"
	member := authz.User(f.member.ID)
	other := decodeResponse[api.Environment](t, connectorResponse(t, f.do("POST", "/api/v1/environments", `{"name":"Unrelated"}`), 201))
	t.Cleanup(func() {
		connectorResponse(t, f.do(http.MethodDelete, "/api/v1/environments/"+other.Id.String(), ""), http.StatusNoContent)
	})
	unknown := servers + "/" + uuid.NewString() + "/zones/created"
	cross := "/api/v1/environments/" + other.Id.String() + "/servers/" + registered.Id.String() + "/zones/created"
	before := upstream.calls.Load()
	for _, operation := range []struct{ method, suffix, input string }{{"PUT", "/rrsets", replace}, {"DELETE", rrDelete, ""}, {"DELETE", "", ""}, {"PATCH", "", `{"kind":"hosted"}`}} {
		for _, p := range []string{path, unknown} {
			connectorResponse(t, f.doAs(member, operation.method, p+operation.suffix, operation.input, version), 403)
		}
		for _, p := range []string{unknown, cross} {
			connectorResponse(t, f.do(operation.method, p+operation.suffix, operation.input, version), 404)
		}
	}
	if upstream.calls.Load() != before {
		t.Fatal("denied or misparented mutation reached the connector")
	}
	connectorResponse(t, f.do("DELETE", path+rrDelete, "", original), 412)
	removed := f.do("DELETE", path+rrDelete, "", version)
	connectorResponse(t, removed, 204)
	f.assertAuditEvent(removed, audit.ActionRRsetDelete)
	connectorResponse(t, f.do("DELETE", path+rrDelete, "", version), 412)
	if remaining := read().Rrsets; len(remaining) != 1 || remaining[0].Name != "txt.new.test." || remaining[0].Type != "TXT" {
		t.Fatal("RRset delete changed a neighbor")
	}
	deleted := f.do("DELETE", path, "")
	connectorResponse(t, deleted, 204)
	f.assertAuditEvent(deleted, audit.ActionZoneDelete)
	var audited string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT details->>'zone_name' FROM audit_events WHERE request_id = $1 AND action = $2", deleted.Header().Get(httpserver.RequestIDHeader), audit.ActionZoneDelete).Scan(&audited); err != nil || audited != created.Name {
		t.Fatalf("zone deletion audit name = %q, %v", audited, err)
	}
	connectorResponse(t, f.do("GET", path, ""), 404)
}

func TestConnectorThrottledReadback(t *testing.T) {
	f, upstream, env, _ := routedConnectorWithBudget(t, &fixtureBudget{})
	servers := "/api/v1/environments/" + env.Id.String() + "/servers"
	primary := registerConnector(t, f, servers, "First", upstream.url)
	alias := registerConnector(t, f, servers, "Alias", upstream.url+"/")
	other := registerConnector(t, f, servers, "Other", newConnectorFixture(t).url)
	path := func(s api.Server) string { return servers + "/" + s.Id.String() + "/zones/zone-1" }
	detail := decodeResponse[api.Zone](t, connectorResponse(t, f.do("GET", path(primary), ""), 200))
	revision := func() db.InventoryRevision {
		t.Helper()
		revisions, err := f.pool.InventoryRevisions(f.ctx, []uuid.UUID{alias.Id})
		if err != nil {
			t.Fatal(err)
		}
		return revisions[alias.Id]
	}
	before := revision()
	upstream.throttleReadback.Store(true)
	const input = `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"}],"comments":[]}`
	res := f.do("PUT", path(primary)+"/rrsets", input, "create."+*detail.ZoneContext)
	problem := decodeResponse[api.Problem](t, connectorResponse(t, res, 502))
	after := revision()
	// An uncertain dispatch suppresses inventory until its deadline.
	if upstream.replacements.Load() != 1 || problem.Code != "dns_provider_outcome_unknown" || !after.Suppressed || after.Generation <= before.Generation {
		t.Fatalf("throttled readback: writes=%d code=%s inventory=%+v -> %+v", upstream.replacements.Load(), problem.Code, before, after)
	}
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND status = 'failed'", res.Header().Get(httpserver.RequestIDHeader)).Scan(&code); err != nil || code != problem.Code {
		t.Fatalf("readback audit: %s, %v", code, err)
	}
	calls := upstream.calls.Load()
	busy := f.do("GET", path(alias), "")
	if decodeResponse[api.Problem](t, connectorResponse(t, busy, 503)).Code != "provider_busy" || busy.Header().Get("Retry-After") == "" || upstream.calls.Load() != calls {
		t.Fatal("alias did not share the cooldown")
	}
	connectorResponse(t, f.do("GET", path(other), ""), 200)
}

func TestSharedZoneBrowsing(t *testing.T) {
	f, upstream, env, _ := routedConnector(t)
	base := "/api/v1/environments/" + env.Id.String() + "/servers"
	registered := registerConnector(t, f, base, "Primary", upstream.url)
	alias := registerConnector(t, f, base, "Alias", upstream.url+"/")
	path := base + "/" + registered.Id.String() + "/zones/zone-1"
	other := base + "/" + alias.Id.String() + "/zones/zone-1"
	viewer := authz.User(f.member.ID)
	target := []authz.ZoneTarget{{ServerID: registered.Id, ZoneID: "zone-1"}}
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, viewer, "", authz.RelationViewer, env.Id, nil, target); err != nil {
		t.Fatal(err)
	}
	read := func(res *httptest.ResponseRecorder, role string) api.Zone {
		t.Helper()
		z := decodeResponse[api.Zone](t, connectorResponse(t, res, 200))
		if z.Role == nil || string(*z.Role) != role || z.ZoneContext == nil || z.CacheTtlMs == nil || *z.CacheTtlMs <= 0 || *z.CacheTtlMs > 10000 {
			t.Fatalf("unexpected zone role, edit context or cache lifetime for %s", role)
		}
		return z
	}
	const readers = 8
	results := make(chan *httptest.ResponseRecorder, readers)
	before := upstream.calls.Load()
	for range readers {
		go func() { results <- f.cachedZone(f.adminPrincipal, path) }()
	}
	for range readers {
		read(<-results, "owner")
	}
	read(f.cachedZone(viewer, path), "viewer")
	if n := upstream.calls.Load() - before; n != 1 {
		t.Fatalf("cold readers and viewer used %d provider calls", n)
	}
	connectorResponse(t, f.cachedZone(viewer, other), 403)
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, viewer, authz.RelationViewer, "", env.Id, target, nil); err != nil {
		t.Fatal(err)
	}
	connectorResponse(t, f.cachedZone(viewer, path), 403)
	read(f.cachedZone(f.adminPrincipal, other), "owner")
	read(f.do("GET", path, ""), "owner")
	read(f.cachedZone(f.adminPrincipal, other), "owner")
	if n := upstream.calls.Load() - before; n != 4 {
		t.Fatalf("registration isolation and forced refresh across aliases used %d calls", n)
	}
	sibling := base + "/" + registered.Id.String() + "/zones/zone-2"
	read(f.cachedZone(f.adminPrincipal, sibling), "owner")
	detail := read(f.cachedZone(f.adminPrincipal, other), "owner")
	const input = `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"}],"comments":[]}`
	connectorResponse(t, f.do("PUT", other+"/rrsets", input, "create."+*detail.ZoneContext), 200)
	before = upstream.calls.Load()
	read(f.cachedZone(f.adminPrincipal, sibling), "owner")
	if upstream.calls.Load() != before {
		t.Fatal("an edit evicted an unrelated zone")
	}
	if z := read(f.cachedZone(f.adminPrincipal, path), "owner"); len(z.Rrsets) != 1 || z.Rrsets[0].Name != "www.example.test." {
		t.Fatal("an edit through an alias left stale records")
	}
	connectorResponse(t, f.do("PATCH", other, `{"kind":"managed"}`), 200)
	if z := read(f.cachedZone(f.adminPrincipal, path), "owner"); z.Kind != "managed" {
		t.Fatal("write through an alias left a stale zone")
	}
}
