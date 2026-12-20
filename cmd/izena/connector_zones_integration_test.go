//go:build integration

package main

import (
	"maps"
	"net/http"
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
	f, upstream, env, provider := routedConnector(t)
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
		if id == "zone-2" {
			upstream.failDelete.Store(true)
			connectorResponse(t, f.do(http.MethodDelete, path, ""), 502)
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
	for _, input := range []string{first, neighbor, replace} {
		res := f.do("PUT", path+"/rrsets", input)
		connectorResponse(t, res, 200)
		f.assertAuditEvent(res, audit.ActionRRsetReplace)
	}
	read := func() api.Zone {
		t.Helper()
		return decodeResponse[api.Zone](t, connectorResponse(t, f.do("GET", path, ""), 200))
	}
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
			connectorResponse(t, f.doAs(member, operation.method, p+operation.suffix, operation.input), 403)
		}
		for _, p := range []string{unknown, cross} {
			connectorResponse(t, f.do(operation.method, p+operation.suffix, operation.input), 404)
		}
	}
	if upstream.calls.Load() != before {
		t.Fatal("denied or misparented mutation reached the connector")
	}
	for range 2 {
		deleted := f.do("DELETE", path+rrDelete, "")
		connectorResponse(t, deleted, 204)
		f.assertAuditEvent(deleted, audit.ActionRRsetDelete)
	}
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
