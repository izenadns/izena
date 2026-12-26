//go:build integration

package main

import (
	"crypto/rand"
	"fmt"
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
)

func TestConnectorRegistration(t *testing.T) {
	f, upstream, env, _ := connectorHTTPFixture(t)
	path := "/api/v1/environments/" + env.Id.String() + "/servers"
	missing := "/api/v1/environments/" + uuid.NewString() + "/servers"
	catalog := decodeResponse[[]api.ServerProvider](t, apiResponse(t, f.do(http.MethodGet, "/api/v1/server-providers", ""), 200))
	if len(catalog) != 1 || catalog[0].Id != "fixture" || !slices.ContainsFunc(catalog[0].Fields, func(field api.ServerProviderField) bool {
		return field.Key == "token" && field.Secret && field.WriteOnly && field.Editable && field.DefaultValue == nil
	}) {
		t.Fatal("provider catalog lost the write-only editable field")
	}
	for _, body := range []string{
		`{"name":"bad","connection":{"provider":"unknown"}}`,
		`{"name":"bad","connection":{"provider":"fixture","settings":{"endpoint":"https://example.test","token":"invalid"}}}`,
	} {
		apiResponse(t, f.do(http.MethodPost, path, body), 400)
	}
	token := rand.Text()
	upstream.wantToken.Store(&token)
	body := registrationBody("Registered", upstream.url, token)
	apiResponse(t, f.do(http.MethodGet, missing, ""), 404)
	apiResponse(t, f.do(http.MethodPost, missing, body), 404)
	before := upstream.calls.Load()
	response := f.do(http.MethodPost, path, body)
	server := decodeResponse[api.Server](t, apiResponse(t, response, 201))
	target := path + "/" + server.Id.String()
	attached := true
	t.Cleanup(func() {
		if attached {
			apiResponse(t, f.do(http.MethodDelete, target, ""), http.StatusNoContent)
		}
	})
	f.assertAuditEvent(response, audit.ActionServerCreate)
	if upstream.calls.Load() == before || server.LastTestStatus == nil || *server.LastTestStatus != "passed" {
		t.Fatal("registration did not pass its initial probe")
	}
	for _, patch := range []string{
		`{"name":"changed","token":"invalid"}`,
		`{"connection":{"provider":"fixture","settings":{"endpoint":"https://other.example.test"}}}`,
	} {
		apiResponse(t, f.do(http.MethodPatch, target, patch), 400)
	}
	rotated := rand.Text()
	upstream.wantToken.Store(&rotated)
	response = f.do(http.MethodPatch, target, fmt.Sprintf(`{"connection":{"provider":"fixture","secrets":{"token":%q}}}`, rotated))
	apiResponse(t, response, 200)
	f.assertAuditEvent(response, audit.ActionServerUpdate)
	before = upstream.calls.Load()
	response = f.do(http.MethodPost, target+"/test", "")
	result := decodeResponse[api.ServerTestResult](t, apiResponse(t, response, http.StatusOK))
	if upstream.calls.Load() == before || result.Status != api.ServerTestResultStatusPassed {
		t.Fatal("the rotated credential did not pass the probe")
	}
	f.assertAuditEvent(response, audit.ActionServerTest)
	for _, p := range []string{target, path} {
		raw := string(apiResponse(t, f.do(http.MethodGet, p, ""), 200))
		if strings.Contains(raw, token) || strings.Contains(raw, rotated) || strings.Contains(raw, `"secrets":`) {
			t.Fatal("public response exposed a credential")
		}
	}
	member := authz.User(f.member.ID)
	selected := authz.ZoneTarget{ServerID: server.Id, ZoneID: "zone-1"}
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, member, "", authz.RelationAdmin, env.Id, nil, []authz.ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	zonePath := target + "/zones/" + selected.ZoneID
	version := zoneEditCondition(t, f, zonePath)
	before = upstream.calls.Load()
	attached = false
	response = f.do(http.MethodDelete, target, "")
	apiResponse(t, response, 204)
	f.assertAuditEvent(response, audit.ActionServerDetach)
	apiResponse(t, f.do(http.MethodGet, target, ""), 404)
	// A stale editor must get a single, fully attributed failure even after detach.
	res := f.do(http.MethodDelete, zonePath, "", version)
	apiResponse(t, res, http.StatusNotFound)
	var events, matched int
	err := f.auditDB.QueryRowContext(f.ctx, `SELECT count(*), count(*) FILTER (
		WHERE environment_id=$2 AND server_id=$3 AND zone_id=$4 AND action=$5
		AND status='failed' AND error_code='not_found') FROM audit_events WHERE request_id=$1`,
		res.Header().Get(httpserver.RequestIDHeader), env.Id, server.Id, selected.ZoneID, audit.ActionZoneDelete).Scan(&events, &matched)
	if err != nil || events != 1 || matched != 1 {
		t.Fatalf("missing server audit %d/%d: %v", matched, events, err)
	}
	if upstream.calls.Load() != before {
		t.Fatal("detach or stale request contacted the provider")
	}
	if grants, err := f.authorization.ReadEnvironmentGrants(f.ctx, env.Id, member); err != nil || len(grants) != 0 {
		t.Fatal("detached server retained selected-zone grants")
	}
	if removed, err := f.authorization.DeleteResourceGrants(f.ctx, authz.Server(env.Id, server.Id)); err != nil || removed {
		t.Fatal("detached server retained authorization data")
	}
}

func TestConnectorScopedDiscovery(t *testing.T) {
	f, upstream, env, _ := connectorHTTPFixture(t)
	base := "/api/v1/environments/" + env.Id.String()
	servers := base + "/servers"
	serverID := registerConnector(t, f, servers, "First", upstream.url).Id
	id := serverID.String()
	alias := registerConnector(t, f, servers, "Second", upstream.url).Id.String()
	target := servers + "/" + id
	selected := target + "/zones/zone-1"
	member := authz.User(f.member.ID)
	grantPath := base + "/grants"
	grant := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"admin","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":"zone-1"}]}`, member.ID, id)
	created := f.do(http.MethodPost, grantPath, grant)
	apiResponse(t, created, 201)
	f.assertGrantPrincipal(t, created, audit.ActionEnvironmentGrantCreate)
	grants := decodeResponse[[]api.EnvironmentGrant](t, apiResponse(t, f.do(http.MethodGet, grantPath, ""), 200))
	if !slices.ContainsFunc(grants, func(g api.EnvironmentGrant) bool {
		return g.PrincipalId == member.ID && g.Scope == api.SelectedZones && len(g.ZoneTargets) == 1 && g.ZoneTargets[0].ServerId.String() == id && g.ZoneTargets[0].ZoneId == "zone-1"
	}) {
		t.Fatal("grant lost its selected registration and zone")
	}
	caps := decodeResponse[api.ServerCapabilities](t, apiResponse(t, f.do(http.MethodGet, target+"/capabilities", ""), 200))
	if caps.Provider != "fixture" || len(caps.ZoneKinds) != 1 || caps.CustomRecordTypes {
		t.Fatal("server capabilities lost zone kinds or exposed custom record types")
	}
	apiResponse(t, f.doAs(member, http.MethodGet, target+"/capabilities", ""), 404)
	get := func(path string) *httptest.ResponseRecorder {
		return f.doAs(member, http.MethodGet, path, "")
	}
	f.assertMemberEnvironment(t, env.Id)
	page := decodeResponse[api.ServerPage](t, apiResponse(t, get(servers+"?limit=1"), 200))
	offset := decodeResponse[api.ServerPage](t, apiResponse(t, get(servers+"?limit=1&offset=1"), 200))
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].Id.String() != id || offset.Total != 1 || len(offset.Items) != 0 {
		t.Fatal("alias leaked through pagination")
	}
	parent := decodeResponse[api.Server](t, apiResponse(t, get(target), 200))
	if parent.Role != nil {
		t.Fatal("zone administrator inherited a role on its parent")
	}
	apiResponse(t, get(servers+"/"+alias), 404)
	checkZones := func(res *httptest.ResponseRecorder, role api.ZoneRole) {
		t.Helper()
		zones := decodeResponse[api.ZonePage](t, apiResponse(t, res, 200))
		if len(zones.Items) != 1 || zones.Items[0].Id != "zone-1" || zones.Items[0].Role == nil || *zones.Items[0].Role != role {
			t.Fatalf("want only zone-1 with role %s", role)
		}
	}
	checkZones(get(target+"/zones"), "admin")
	zone := decodeResponse[api.Zone](t, apiResponse(t, get(selected), 200))
	if zone.Role == nil || *zone.Role != "admin" || zone.Capabilities == nil || !zone.Capabilities.Dnssec.Inspect || !zone.Capabilities.ViewSoa || len(zone.Capabilities.RecordTypes) == 0 || zone.Capabilities.CustomRecordTypes {
		t.Fatal("unexpected zone role or capabilities")
	}

	// An administrator using a scoped token sees only its allowed zone, at the narrower role.
	token := f.scopedAdmin(t, db.CredentialGrant{EnvironmentID: env.Id, Role: string(authz.RelationViewer), ServerID: &serverID, ZoneID: new("zone-1")})
	getAsToken := func(path string) *httptest.ResponseRecorder {
		return f.doAs(token, http.MethodGet, path, "")
	}
	visible := decodeResponse[api.ServerPage](t, apiResponse(t, getAsToken(servers), 200))
	if visible.Total != 1 || len(visible.Items) != 1 || visible.Items[0].Id != serverID || visible.Items[0].Role != nil {
		t.Fatal("scoped token inherited administrator access to a parent or alias")
	}
	checkZones(getAsToken(target+"/zones"), "viewer")
	detail := decodeResponse[api.Zone](t, apiResponse(t, getAsToken(selected), 200))
	if detail.Role == nil || *detail.Role != "viewer" {
		t.Fatal("zone detail exceeded token role")
	}
	expected := zoneEditCondition(t, f, servers+"/"+alias+"/zones/zone-1")
	before := upstream.calls.Load()
	for _, op := range []struct{ method, suffix, body string }{
		{"GET", "", ""}, {"PATCH", "", `{"kind":"hosted"}`}, {"DELETE", "", ""}, {"GET", "/dnssec", ""}, {"POST", "/actions/notify", ""},
	} {
		apiResponse(t, f.doAs(member, op.method, servers+"/"+alias+"/zones/zone-1"+op.suffix, op.body, expected), 403)
	}
	if upstream.calls.Load() != before {
		t.Fatal("out-of-scope alias contacted the provider")
	}
	revoked := f.do(http.MethodDelete, grantPath+"/user/"+member.ID.String()+"/admin", "")
	apiResponse(t, revoked, 204)
	f.assertGrantPrincipal(t, revoked, audit.ActionEnvironmentGrantDelete)
}
