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
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
)

func TestConnectorRegistration(t *testing.T) {
	f, upstream, env, _ := routedConnector(t)
	path := "/api/v1/environments/" + env.Id.String() + "/servers"
	missing := "/api/v1/environments/" + uuid.NewString() + "/servers"
	catalog := decodeResponse[[]api.ServerProvider](t, connectorResponse(t, f.do(http.MethodGet, "/api/v1/server-providers", ""), 200))
	if len(catalog) != 1 || catalog[0].Id != "fixture" || !slices.ContainsFunc(catalog[0].Fields, func(field api.ServerProviderField) bool {
		return field.Key == "token" && field.Secret && field.WriteOnly && field.Editable && field.DefaultValue == nil
	}) {
		t.Fatal("provider catalog lost the write-only editable field")
	}
	for _, body := range []string{
		`{"name":"bad","connection":{"provider":"unknown"}}`,
		`{"name":"bad","connection":{"provider":"fixture","settings":{"endpoint":"https://example.test","token":"invalid"}}}`,
		`{"name":"bad","base_url":"https://example.test","connection":{"provider":"fixture"}}`,
		`{"name":"bad","base_url":"https://example.test","server_id":"target","api_key":"invalid"}`,
	} {
		connectorResponse(t, f.do(http.MethodPost, path, body), 400)
	}
	token := rand.Text()
	upstream.wantToken.Store(&token)
	body := registrationBody("Registered", upstream.url, token)
	connectorResponse(t, f.do(http.MethodGet, missing, ""), 404)
	connectorResponse(t, f.do(http.MethodPost, missing, body), 404)
	before := upstream.calls.Load()
	response := f.do(http.MethodPost, path, body)
	server := decodeResponse[api.Server](t, connectorResponse(t, response, 201))
	target := path + "/" + server.Id.String()
	attached := true
	t.Cleanup(func() {
		if attached {
			connectorResponse(t, f.do(http.MethodDelete, target, ""), http.StatusNoContent)
		}
	})
	f.assertAuditEvent(response, audit.ActionServerCreate)
	if upstream.calls.Load() == before || server.LastTestStatus == nil || *server.LastTestStatus != "passed" {
		t.Fatal("registration did not pass its initial probe")
	}
	for _, patch := range []string{
		`{"name":"changed","api_key":"invalid"}`, `{"server_id":"other"}`,
		`{"connection":{"provider":"fixture","settings":{"endpoint":"https://other.example.test"}}}`,
	} {
		connectorResponse(t, f.do(http.MethodPatch, target, patch), 400)
	}
	rotated := rand.Text()
	upstream.wantToken.Store(&rotated)
	response = f.do(http.MethodPatch, target, fmt.Sprintf(`{"connection":{"provider":"fixture","secrets":{"token":%q}}}`, rotated))
	connectorResponse(t, response, 200)
	f.assertAuditEvent(response, audit.ActionServerUpdate)
	before = upstream.calls.Load()
	response = f.do(http.MethodPost, target+"/test", "")
	result := decodeResponse[api.ServerTestResult](t, connectorResponse(t, response, http.StatusOK))
	if upstream.calls.Load() == before || result.Status != api.ServerTestResultStatusPassed {
		t.Fatal("the rotated credential did not pass the probe")
	}
	f.assertAuditEvent(response, audit.ActionServerTest)
	for _, p := range []string{target, path} {
		raw := string(connectorResponse(t, f.do(http.MethodGet, p, ""), 200))
		if strings.Contains(raw, token) || strings.Contains(raw, rotated) || strings.Contains(raw, `"secrets":`) {
			t.Fatal("public response exposed a credential")
		}
	}
	member := authz.User(f.member.ID)
	selected := authz.ZoneTarget{ServerID: server.Id, ZoneID: "zone-1"}
	if err := f.authorization.ChangeEnvironmentGrant(f.ctx, member, "", authz.RelationAdmin, env.Id, nil, []authz.ZoneTarget{selected}); err != nil {
		t.Fatal(err)
	}
	before = upstream.calls.Load()
	attached = false
	response = f.do(http.MethodDelete, target, "")
	connectorResponse(t, response, 204)
	f.assertAuditEvent(response, audit.ActionServerDetach)
	connectorResponse(t, f.do(http.MethodGet, target, ""), 404)
	if upstream.calls.Load() != before {
		t.Fatal("detaching a registration contacted the provider")
	}
	if grants, err := f.authorization.ReadEnvironmentGrants(f.ctx, env.Id, member); err != nil || len(grants) != 0 {
		t.Fatal("detached server retained selected-zone grants")
	}
	if removed, err := f.authorization.DeleteResourceGrants(f.ctx, authz.Server(env.Id, server.Id)); err != nil || removed {
		t.Fatal("detached server retained authorization data")
	}
}

func TestConnectorScopedDiscovery(t *testing.T) {
	f, upstream, env, _ := routedConnector(t)
	base := "/api/v1/environments/" + env.Id.String()
	servers := base + "/servers"
	id := registerConnector(t, f, servers, "First", upstream.url).Id.String()
	alias := registerConnector(t, f, servers, "Second", upstream.url).Id.String()
	target := servers + "/" + id
	selected := target + "/zones/zone-1"
	member := authz.User(f.member.ID)
	grantPath := base + "/grants"
	auditPrincipal := func(res *httptest.ResponseRecorder, action audit.Action) {
		t.Helper()
		f.assertAuditEvent(res, action)
		var name string
		err := f.auditDB.QueryRowContext(f.ctx, "SELECT details->>'user_name' FROM audit_events WHERE request_id = $1 AND action = $2", res.Header().Get(httpserver.RequestIDHeader), action).Scan(&name)
		if err != nil || name != f.member.DisplayName {
			t.Fatalf("missing principal name in %s audit: %v", action, err)
		}
	}
	grant := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"admin","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":"zone-1"}]}`, member.ID, id)
	created := f.do(http.MethodPost, grantPath, grant)
	connectorResponse(t, created, 201)
	auditPrincipal(created, audit.ActionEnvironmentGrantCreate)
	grants := decodeResponse[[]api.EnvironmentGrant](t, connectorResponse(t, f.do(http.MethodGet, grantPath, ""), 200))
	if !slices.ContainsFunc(grants, func(g api.EnvironmentGrant) bool {
		return g.PrincipalId == member.ID && g.Scope == api.SelectedZones && len(g.ZoneTargets) == 1 && g.ZoneTargets[0].ServerId.String() == id && g.ZoneTargets[0].ZoneId == "zone-1"
	}) {
		t.Fatal("grant lost its selected registration and zone")
	}
	caps := decodeResponse[api.ServerCapabilities](t, connectorResponse(t, f.do(http.MethodGet, target+"/capabilities", ""), 200))
	if caps.Provider != "fixture" || len(caps.ZoneKinds) != 1 || caps.CustomRecordTypes {
		t.Fatal("server capabilities lost zone kinds or exposed custom record types")
	}
	connectorResponse(t, f.doAs(member, http.MethodGet, target+"/capabilities", ""), 404)
	hierarchy := func(t *testing.T, get func(string) *httptest.ResponseRecorder, count int64, parentRole, zoneRole string, selectedOnly bool) {
		t.Helper()
		connectorResponse(t, get(base), 200)
		envs := decodeResponse[api.EnvironmentPage](t, connectorResponse(t, get("/api/v1/environments?limit=1"), 200))
		if envs.Total != 1 || len(envs.Items) != 1 || envs.Items[0].Id != env.Id {
			t.Fatal("scope exposed unrelated environments or hid its parent")
		}
		page := decodeResponse[api.ServerPage](t, connectorResponse(t, get(servers+"?limit=1"), 200))
		if page.Total != count || len(page.Items) != 1 {
			t.Fatal("server page was not scoped before pagination")
		}
		parent := decodeResponse[api.Server](t, connectorResponse(t, get(target), 200))
		if parentRole == "" && parent.Role != nil || parentRole != "" && (parent.Role == nil || string(*parent.Role) != parentRole) {
			t.Fatal("unexpected role on the parent registration")
		}
		if count == 1 {
			offset := decodeResponse[api.ServerPage](t, connectorResponse(t, get(servers+"?limit=1&offset=1"), 200))
			if page.Items[0].Id.String() != id || offset.Total != 1 || len(offset.Items) != 0 {
				t.Fatal("alias leaked through pagination")
			}
			if res := get(servers + "/" + alias); res.Code != 403 && res.Code != 404 {
				t.Fatal("alias visible outside grant")
			}
		}
		zones := decodeResponse[api.ZonePage](t, connectorResponse(t, get(target+"/zones"), 200))
		found, sibling := false, false
		for _, z := range zones.Items {
			if z.Id == "zone-1" && z.Role != nil && string(*z.Role) == zoneRole {
				found = true
			}
			if z.Id == "zone-2" {
				sibling = true
			}
		}
		if !found || selectedOnly && len(zones.Items) != 1 || !selectedOnly && !sibling {
			t.Fatal("incorrect zone scope or effective role")
		}
		zone := decodeResponse[api.Zone](t, connectorResponse(t, get(selected), 200))
		if zone.Role == nil || string(*zone.Role) != zoneRole || zone.Capabilities == nil || !zone.Capabilities.Dnssec.Inspect || !zone.Capabilities.ViewSoa || len(zone.Capabilities.RecordTypes) == 0 {
			t.Fatal("zone role or capabilities lost")
		}
		if zone.Capabilities.CustomRecordTypes {
			t.Fatal("the public zone advertised unsupported custom record types")
		}
	}
	hierarchy(t, func(path string) *httptest.ResponseRecorder { return f.doAs(member, http.MethodGet, path, "") }, 1, "", "admin", true)
	serverID := uuid.MustParse(id)
	for _, scope := range []struct {
		name   string
		server *uuid.UUID
		zone   *string
		count  int64
		role   string
	}{{"environment", nil, nil, 2, "viewer"}, {"server", &serverID, nil, 1, "viewer"}, {"zone", &serverID, new("zone-1"), 1, ""}} {
		t.Run(scope.name, func(t *testing.T) {
			actor := f.adminPrincipal
			actor.CredentialID = uuid.New()
			grant := db.CredentialGrant{EnvironmentID: env.Id, Role: string(authz.RelationViewer), ServerID: scope.server, ZoneID: scope.zone}
			if err := f.pool.CreateAPIToken(f.ctx, db.APITokenRecord{Status: db.APITokenActive, ID: actor.CredentialID, UserID: actor.ID, Name: "scoped", CreatedAt: time.Now(), Grants: []db.CredentialGrant{grant}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.pool.DeleteAPIToken(f.ctx, actor.CredentialID) })
			deps := f.dependencies
			deps.Bearer = securityTestBearer{principal: actor}
			app := newHTTPServer(&config.Config{PublicURL: "http://izena.test", HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, f.ctx, deps)
			hierarchy(t, func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequestWithContext(f.ctx, http.MethodGet, "http://izena.test"+path, nil)
				req.Header.Set("Authorization", "Bearer "+rand.Text())
				res := httptest.NewRecorder()
				app.Handler.ServeHTTP(res, req)
				return res
			}, scope.count, scope.role, "viewer", scope.zone != nil)
		})
	}
	before := upstream.calls.Load()
	for _, op := range []struct{ method, suffix, body string }{
		{"GET", "", ""}, {"PATCH", "", `{"kind":"hosted"}`}, {"DELETE", "", ""}, {"GET", "/dnssec", ""}, {"POST", "/actions/notify", ""},
	} {
		connectorResponse(t, f.doAs(member, op.method, servers+"/"+alias+"/zones/zone-1"+op.suffix, op.body), 403)
	}
	if upstream.calls.Load() != before {
		t.Fatal("out-of-scope alias contacted the provider")
	}
	revoked := f.do(http.MethodDelete, grantPath+"/user/"+member.ID.String()+"/admin", "")
	connectorResponse(t, revoked, 204)
	auditPrincipal(revoked, audit.ActionEnvironmentGrantDelete)
}
