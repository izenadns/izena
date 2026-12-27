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
	f, upstream, env, provider := connectorHTTPFixtureWithBudget(t, budget)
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
	// The connector may normalize settings. A different target must never
	// inherit grants or relationships implicitly.
	unnormalized := upstream.url + "/"
	for _, key := range []string{unnormalized, primary.TargetKey} {
		seedConnectorBinding(t, f.auditDB, alias.ID, key, unnormalized)
		saved, err := f.pool.ServerByID(f.ctx, alias.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.RefreshBindings(f.ctx, f.pool); err != nil {
			t.Fatal(err)
		}
		refreshed, err := f.pool.ServerByID(f.ctx, alias.ID)
		if key != primary.TargetKey {
			if err != nil || refreshed.TargetKey != key || !refreshed.InvalidBinding || refreshed.LastTestStatus == nil || *refreshed.LastTestStatus != "failed" {
				t.Fatal("identity mismatch left the route available")
			}
			continue
		}
		if err != nil || refreshed.TargetKey != primary.TargetKey || !maps.Equal(refreshed.Settings, primary.Settings) || !refreshed.ConfigurationUpdatedAt.After(saved.ConfigurationUpdatedAt) {
			t.Fatal("binding refresh did not normalize settings on the original target")
		}
	}
	member := authz.User(f.member.ID)
	for _, id := range []string{"zone-1", "zone-2"} {
		targets := []authz.ResourceTarget{{Parent: db.ServerParent(primary.ID), ItemID: id}, {Parent: db.ServerParent(alias.ID), ItemID: id}}
		if err := f.authorization.ChangeEnvironmentGrant(f.ctx, member, "", authz.RelationOperator, env.Id, nil, targets); err != nil {
			t.Fatal(err)
		}
		path := base + "/" + primary.ID.String() + "/zones/" + id
		other := base + "/" + alias.ID.String() + "/zones/" + id
		apiResponse(t, f.doAs(member, http.MethodGet, other, ""), 200)
		expected := zoneEditCondition(t, f, path)
		if id == "zone-1" {
			for _, afterCleanup := range []bool{false, true} {
				if afterCleanup {
					budget.refuseDebit.Store(2)
				} else {
					budget.refuseCheck.Store(2)
				}
				before := upstream.calls.Load()
				res := f.do(http.MethodDelete, path, "", expected)
				problem := decodeResponse[api.Problem](t, apiResponse(t, res, 503))
				if upstream.calls.Load() != before+1 || problem.Code != "provider_busy" || res.Header().Get("Retry-After") == "" ||
					(problem.GrantsRemoved != nil && *problem.GrantsRemoved) != afterCleanup {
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
				apiResponse(t, f.doAs(member, http.MethodGet, other, ""), status)
			}
		} else {
			upstream.failDelete.Store(true)
			failure := decodeResponse[api.Problem](t, apiResponse(t, f.do(http.MethodDelete, path, "", expected), 502))
			if failure.GrantsRemoved == nil || !*failure.GrantsRemoved || failure.Code != "dns_provider_outcome_unknown" {
				t.Fatal("uncertain deletion lost its grant cleanup warning or outcome")
			}
			apiResponse(t, f.doAs(member, http.MethodGet, path, ""), 403)
			apiResponse(t, f.doAs(member, http.MethodGet, other, ""), 403)
			inspection := decodeResponse[api.Zone](t, apiResponse(t, f.do(http.MethodGet, other, ""), 200))
			if inspection.ZoneContext != nil {
				t.Fatal("inspection during uncertain deletion exposed an edit condition")
			}
			apiResponse(t, f.do(http.MethodDelete, path, "", expected), 503)
			expireDispatch(t, f, primary.ID)
		}
		deleted := f.do(http.MethodDelete, path, "", zoneEditCondition(t, f, path))
		apiResponse(t, deleted, 204)
		f.assertAuditEvent(deleted, audit.ActionZoneDelete)
		apiResponse(t, f.do(http.MethodGet, other, ""), 404)
		if grants, err := f.authorization.ReadEnvironmentGrants(f.ctx, env.Id, member); err != nil || len(grants) != 0 {
			t.Fatal("deleted zone retained a grant on an alias")
		}
	}
}

func TestConnectorZoneMutations(t *testing.T) {
	f, upstream, env, _ := connectorHTTPFixture(t)
	servers := "/api/v1/environments/" + env.Id.String() + "/servers"
	registered := registerConnector(t, f, servers, "Registered", upstream.url)
	zones := servers + "/" + registered.Id.String() + "/zones"
	apiResponse(t, f.do("PUT", zones+"/zone-2/dnssec", `{"enabled":true}`, zoneEditCondition(t, f, zones+"/zone-2")), 200)
	status := decodeResponse[api.DNSSEC](t, apiResponse(t, f.do("GET", zones+"/zone-2/dnssec", ""), 200))
	if !status.Enabled || status.Active == nil || *status.Active {
		t.Fatal("the DNSSEC read must distinguish enabled signing from active keys")
	}
	list := decodeResponse[api.ZonePage](t, apiResponse(t, f.do("GET", zones, ""), 200))
	signing := map[string]*bool{}
	for _, z := range list.Items {
		signing[z.Id] = z.Dnssec
	}
	if signing["zone-1"] == nil || *signing["zone-1"] || signing["zone-2"] == nil || !*signing["zone-2"] {
		t.Fatal("zone list lost the signing state")
	}
	signed := decodeResponse[api.Zone](t, apiResponse(t, f.do("GET", zones+"/zone-2", ""), 200))
	if signed.DnssecDetails == nil || !signed.DnssecDetails.Enabled || signed.PublishedRrsets == nil || !slices.ContainsFunc(*signed.PublishedRrsets, func(s api.PublishedRRset) bool {
		return s.Name == "sibling.test." && s.Type == "DNSKEY" && len(s.Records) > 0
	}) {
		t.Fatal("signed zone lost its published DNSKEY")
	}
	const body = `{"name":"new.test.","kind":"hosted","settings":{"locations":["east","west"]}}`
	response := f.do("POST", zones, body)
	created := decodeResponse[api.Zone](t, apiResponse(t, response, 201))
	if created.Id != "created" || created.Name != "new.test." || created.Kind != "hosted" {
		t.Fatal("zone creation lost its opaque ID or metadata")
	}
	f.assertAuditEvent(response, audit.ActionZoneCreate)
	var count int
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT count(*) FROM audit_events WHERE parent_kind='dns.server' AND parent_id = $1 AND action = $2 AND resource_id = $3 AND item_id = $4", registered.Id, audit.ActionZoneCreate, created.Name, created.Id).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected one creation audit with the requested name and returned zone ID, got %d: %v", count, err)
	}
	apiResponse(t, f.do("POST", zones, body), 409)
	path := zones + "/" + created.Id
	expected := zoneEditCondition(t, f, path)
	rejected := f.do("PATCH", path, `{"kind":"unsupported"}`, expected)
	if !strings.Contains(string(apiResponse(t, rejected, 422)), "requires additional settings") {
		t.Fatal("lost the connector's sanitized rejection")
	}
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND action = $2 AND status = 'failed'", rejected.Header().Get(httpserver.RequestIDHeader), audit.ActionZoneUpdate).Scan(&code); err != nil || code != "dns_provider_unsupported" {
		t.Fatalf("unsupported edit audit: %s, %v", code, err)
	}
	response = f.do("PATCH", path, `{"kind":"managed"}`, expected)
	updated := decodeResponse[api.Zone](t, apiResponse(t, response, 200))
	if updated.Kind != "managed" {
		t.Fatal("edit did not return the updated kind")
	}
	f.assertAuditEvent(response, audit.ActionZoneUpdate)
	const first = `{"name":"www.new.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"},{"content":"192.0.2.2"}],"comments":[]}`
	const neighbor = `{"name":"txt.new.test.","type":"TXT","ttl":300,"records":[{"content":"neighbor"}],"comments":[]}`
	const replace = `{"name":"www.new.test.","type":"A","ttl":120,"records":[{"content":"192.0.2.2"}],"comments":[]}`
	read := func() api.Zone {
		t.Helper()
		return decodeResponse[api.Zone](t, apiResponse(t, f.do("GET", path, ""), 200))
	}
	detail := read()
	if detail.ZoneContext == nil {
		t.Fatal("missing zone context")
	}
	create := "create." + *detail.ZoneContext
	sets := path + "/rrsets"
	apiResponse(t, f.do("PUT", sets, first), 428)
	apiResponse(t, f.do("PUT", sets, first, "invalid"), 400)
	save := func(input, condition string) string {
		t.Helper()
		res := f.do("PUT", sets, input, condition)
		set := decodeResponse[api.RRset](t, apiResponse(t, res, 200))
		f.assertAuditEvent(res, audit.ActionRRsetReplace)
		if set.ResourceVersion == nil {
			t.Fatal("missing set version")
		}
		return *set.ResourceVersion
	}
	original := save(first, create)
	save(neighbor, create)
	apiResponse(t, f.do("PUT", sets, replace, create), 412)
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
	apiResponse(t, f.do("PATCH", sets, `{"base":`+string(raw)+`,"changes":[{}]}`, original), 400)
	altered := strings.Replace(patch("1", "3"), "192.0.2.1", "192.0.2.9", 1)
	apiResponse(t, f.do("PATCH", sets, altered, original), 412)
	if upstream.calls.Load() != calls {
		t.Fatal("invalid changes or a modified base reached the provider")
	}
	apiResponse(t, f.do("PATCH", sets, patch("1", "3"), original), 200)
	apiResponse(t, f.do("PATCH", sets, patch("1", "4"), original), 409)
	apiResponse(t, f.do("PUT", sets, replace, original), 412)
	merged := decodeResponse[api.RRset](t, apiResponse(t, f.do("PATCH", sets, patch("2", "4"), original), 200))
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
	other := decodeResponse[api.Environment](t, apiResponse(t, f.do("POST", "/api/v1/environments", `{"name":"Unrelated"}`), 201))
	t.Cleanup(func() {
		apiResponse(t, f.do(http.MethodDelete, "/api/v1/environments/"+other.Id.String(), ""), http.StatusNoContent)
	})
	unknown := servers + "/" + uuid.NewString() + "/zones/created"
	cross := "/api/v1/environments/" + other.Id.String() + "/servers/" + registered.Id.String() + "/zones/created"
	before := upstream.calls.Load()
	// A member cannot distinguish a missing server from a forbidden one.
	for _, p := range []string{path, unknown} {
		res := f.doAs(member, http.MethodDelete, p+rrDelete, "", version)
		apiResponse(t, res, http.StatusForbidden)
		err := f.auditDB.QueryRowContext(f.ctx, `SELECT count(*) FROM audit_events WHERE request_id = $1
			AND action = $2 AND status='failed' AND resource_id='www.new.test./A' AND details->>'rrset_name'='www.new.test.' AND details->>'rrset_type'='A'`,
			res.Header().Get(httpserver.RequestIDHeader), audit.ActionRRsetDelete).Scan(&count)
		if err != nil || count != 1 {
			t.Fatalf("denied RRset deletion audit count = %d, %v", count, err)
		}
	}
	for _, p := range []string{unknown, cross} {
		apiResponse(t, f.do(http.MethodDelete, p+rrDelete, "", version), http.StatusNotFound)
	}
	if upstream.calls.Load() != before {
		t.Fatal("denied or misparented mutation reached the connector")
	}
	apiResponse(t, f.do("DELETE", path+rrDelete, "", original), 412)
	removed := f.do("DELETE", path+rrDelete, "", version)
	apiResponse(t, removed, 204)
	f.assertAuditEvent(removed, audit.ActionRRsetDelete)
	apiResponse(t, f.do("DELETE", path+rrDelete, "", version), 412)
	if remaining := read().Rrsets; len(remaining) != 1 || remaining[0].Name != "txt.new.test." || remaining[0].Type != "TXT" {
		t.Fatal("RRset delete changed a neighbor")
	}
	deleted := f.do("DELETE", path, "", expected)
	apiResponse(t, deleted, 204)
	f.assertAuditEvent(deleted, audit.ActionZoneDelete)
	var audited, provider string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT details->>'item_name', details->>'parent_provider' FROM audit_events WHERE request_id = $1 AND action = $2", deleted.Header().Get(httpserver.RequestIDHeader), audit.ActionZoneDelete).Scan(&audited, &provider); err != nil || audited != created.Name || provider != registered.Provider {
		t.Fatalf("zone deletion audit name = %q, provider = %q, %v", audited, provider, err)
	}
	apiResponse(t, f.do("GET", path, ""), 404)

	// The provider reuses its opaque ID. An old confirmation cannot remove
	// the replacement or the grants assigned to it.
	replacement := decodeResponse[api.Zone](t, apiResponse(t, f.do("POST", zones, body), 201))
	if replacement.Id != created.Id {
		t.Fatal("fixture did not reuse the deleted zone ID")
	}
	target := []authz.ResourceTarget{{Parent: db.ServerParent(registered.Id), ItemID: replacement.Id}}
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, member, "", authz.RelationViewer, env.Id, nil, target); err != nil {
		t.Fatal(err)
	}
	// An uncacheable live read must return the same new context as a full read.
	upstream.incomplete.Store(true)
	currentCondition := zoneEditCondition(t, f, path)
	upstream.incomplete.Store(false)
	before = upstream.calls.Load()
	apiResponse(t, f.do("DELETE", path, "", expected), 412)
	apiResponse(t, f.do("PUT", path+"/dnssec", `{"enabled":true}`, expected), 412)
	apiResponse(t, f.do("PUT", sets, first, create), 412)
	if upstream.calls.Load() != before || currentCondition == expected || zoneEditCondition(t, f, path) != currentCondition {
		t.Fatal("stale confirmation reached or changed the replacement")
	}
	apiResponse(t, f.doAs(member, http.MethodGet, path, ""), 200)
}

func TestZoneRecreatedAfterUpstreamRemoval(t *testing.T) {
	f, upstream, env, _ := connectorHTTPFixture(t)
	servers := "/api/v1/environments/" + env.Id.String() + "/servers"
	primary := registerConnector(t, f, servers, "Primary", upstream.url)
	alias := registerConnector(t, f, servers, "Alias", upstream.url+"/")
	zones := servers + "/" + primary.Id.String() + "/zones"
	path := servers + "/" + alias.Id.String() + "/zones/created"
	const body = `{"name":"new.test.","kind":"hosted","settings":{"locations":["east","west"]}}`
	apiResponse(t, f.do("POST", zones, body), 201)
	old := zoneEditCondition(t, f, path)
	sibling := zoneEditCondition(t, f, zones+"/zone-1")

	// No Izena delete ran to retire the old editor's confirmation.
	removeUpstream := func() {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, upstream.url+"/delete_zone/created", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	removeUpstream()
	apiResponse(t, f.do("GET", path, ""), 404)
	apiResponse(t, f.do("POST", zones, body), 201)
	current := zoneEditCondition(t, f, path)
	apiResponse(t, f.do("POST", zones, body), 409)
	before := upstream.calls.Load()
	apiResponse(t, f.do("DELETE", path, "", old), 412)
	if before != upstream.calls.Load() || sibling != zoneEditCondition(t, f, zones+"/zone-1") {
		t.Fatal("stale delete reached the provider or recreation invalidated an unrelated zone")
	}
	// The provider applies another recreation, but cannot confirm the result.
	removeUpstream()
	upstream.failCreateReply.Store(true)
	apiResponse(t, f.do("POST", zones, body), 502)
	inspection := decodeResponse[api.Zone](t, apiResponse(t, f.do("GET", path, ""), 200))
	if inspection.ZoneContext != nil {
		t.Fatal("alias exposed an edit condition while creation was uncertain")
	}
	before = upstream.calls.Load()
	const rrset = `{"name":"www.new.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"}],"comments":[]}`
	blocked := f.do("PUT", path+"/rrsets", rrset, current)
	if problem := decodeResponse[api.Problem](t, apiResponse(t, blocked, 503)); problem.Code != "dns_not_dispatched" || before != upstream.calls.Load() {
		t.Fatal("alias reached provider preflight during an uncertain creation")
	}
	expireDispatch(t, f, primary.Id)
	before = upstream.calls.Load()
	apiResponse(t, f.do("DELETE", path, "", current), 412)
	if before != upstream.calls.Load() {
		t.Fatal("stale confirmation reached the provider after an uncertain creation")
	}
	apiResponse(t, f.do("DELETE", path, "", zoneEditCondition(t, f, path)), 204)
}

func TestConnectorThrottledReadback(t *testing.T) {
	f, upstream, env, _ := connectorHTTPFixtureWithBudget(t, &fixtureBudget{})
	servers := "/api/v1/environments/" + env.Id.String() + "/servers"
	primary := registerConnector(t, f, servers, "First", upstream.url)
	alias := registerConnector(t, f, servers, "Alias", upstream.url+"/")
	other := registerConnector(t, f, servers, "Other", newConnectorFixture(t).url)
	path := func(s api.Server) string { return servers + "/" + s.Id.String() + "/zones/zone-1" }
	detail := decodeResponse[api.Zone](t, apiResponse(t, f.do("GET", path(primary), ""), 200))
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
	problem := decodeResponse[api.Problem](t, apiResponse(t, res, 502))
	after := revision()
	// An uncertain record edit suppresses counts without cancelling the listing.
	if upstream.replacements.Load() != 1 || problem.Code != "dns_provider_outcome_unknown" || !after.Suppressed || after.Revision <= before.Revision {
		t.Fatalf("throttled readback: writes=%d code=%s inventory=%+v -> %+v", upstream.replacements.Load(), problem.Code, before, after)
	}
	var code string
	if err := f.auditDB.QueryRowContext(f.ctx, "SELECT error_code FROM audit_events WHERE request_id = $1 AND status = 'failed'", res.Header().Get(httpserver.RequestIDHeader)).Scan(&code); err != nil || code != problem.Code {
		t.Fatalf("readback audit: %s, %v", code, err)
	}
	calls := upstream.calls.Load()
	busy := f.do("GET", path(alias), "")
	if decodeResponse[api.Problem](t, apiResponse(t, busy, 503)).Code != "provider_busy" || busy.Header().Get("Retry-After") == "" || upstream.calls.Load() != calls {
		t.Fatal("alias did not share the cooldown")
	}
	apiResponse(t, f.do("GET", path(other), ""), 200)
	expireDispatch(t, f, primary.Id)
}

func TestSharedZoneBrowsing(t *testing.T) {
	f, upstream, env, _ := connectorHTTPFixture(t)
	base := "/api/v1/environments/" + env.Id.String() + "/servers"
	registered := registerConnector(t, f, base, "Primary", upstream.url)
	alias := registerConnector(t, f, base, "Alias", upstream.url+"/")
	path := base + "/" + registered.Id.String() + "/zones/zone-1"
	other := base + "/" + alias.Id.String() + "/zones/zone-1"
	viewer := authz.User(f.member.ID)
	target := []authz.ResourceTarget{{Parent: db.ServerParent(registered.Id), ItemID: "zone-1"}}
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, viewer, "", authz.RelationViewer, env.Id, nil, target); err != nil {
		t.Fatal(err)
	}
	read := func(res *httptest.ResponseRecorder, role string) api.Zone {
		t.Helper()
		z := decodeResponse[api.Zone](t, apiResponse(t, res, 200))
		if z.Role == nil || string(*z.Role) != role || z.ZoneContext == nil {
			t.Fatalf("unexpected zone role or edit context for %s", role)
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
	apiResponse(t, f.cachedZone(viewer, other), 403)
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, viewer, authz.RelationViewer, "", env.Id, target, nil); err != nil {
		t.Fatal(err)
	}
	apiResponse(t, f.cachedZone(viewer, path), 403)
	read(f.cachedZone(f.adminPrincipal, other), "owner")
	if upstream.featureUses.Load() != 0 {
		t.Fatal("an alias reused another registration's endpoint features")
	}
	sibling := base + "/" + alias.Id.String() + "/zones/zone-2"
	read(f.cachedZone(f.adminPrincipal, sibling), "owner")
	if upstream.featureUses.Load() != 1 {
		t.Fatal("a cacheable sibling read did not reuse endpoint features")
	}
	read(f.do("GET", other, ""), "owner")
	if upstream.featureUses.Load() != 1 {
		t.Fatal("a forced refresh reused endpoint features")
	}
	read(f.cachedZone(f.adminPrincipal, path), "owner")
	if n := upstream.calls.Load() - before; n != 5 {
		t.Fatalf("registration isolation and forced refresh across aliases used %d calls", n)
	}
	detail := read(f.cachedZone(f.adminPrincipal, other), "owner")
	uses := upstream.featureUses.Load()
	const input = `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"}],"comments":[]}`
	apiResponse(t, f.do("PUT", other+"/rrsets", input, "create."+*detail.ZoneContext), 200)
	if upstream.featureUses.Load() != uses {
		t.Fatal("a record write reused endpoint features")
	}
	before = upstream.calls.Load()
	read(f.cachedZone(f.adminPrincipal, sibling), "owner")
	if upstream.calls.Load() != before {
		t.Fatal("an edit evicted an unrelated zone")
	}
	if z := read(f.cachedZone(f.adminPrincipal, path), "owner"); len(z.Rrsets) != 1 || z.Rrsets[0].Name != "www.example.test." {
		t.Fatal("an edit through an alias left stale records")
	}
	apiResponse(t, f.do("PATCH", other, `{"kind":"managed"}`, *detail.ZoneContext), 200)
	if z := read(f.cachedZone(f.adminPrincipal, path), "owner"); z.Kind != "managed" {
		t.Fatal("write through an alias left a stale zone")
	}
}
