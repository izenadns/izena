//go:build integration && powerdns

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/db"

	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/server"
)

func TestPowerDNSStartupWithInvalidSavedURL(t *testing.T) {
	const email = "powerdns-startup@example.test"
	password := rand.Text()
	databaseURL := url.URL{Scheme: "file", Path: t.TempDir()}
	t.Setenv(config.EnvDevMode, "true")
	t.Setenv(config.EnvDatabaseURL, databaseURL.String())
	t.Setenv(config.EnvEncryptionKeyFile, writeSQLiteTestFile(t, base64.StdEncoding.EncodeToString(make([]byte, 32))))
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "PowerDNS startup")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, writeSQLiteTestFile(t, password))
	t.Setenv(config.EnvBootstrapEnvironmentName, "Default")

	origin, stop := startSQLiteApplication(t, "127.0.0.1:0")
	browser := newSQLiteBrowser(t, origin)
	browser.login(email, password)
	csrf := browser.session().CsrfToken
	browser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": rand.Text()}, csrf, http.StatusNoContent)
	csrf = browser.session().CsrfToken
	environment := decodeSQLiteResponse[api.Environment](t, browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "Saved connections"}, csrf, http.StatusCreated))
	path := "/api/v1/environments/" + environment.Id.String()
	create := func(name string) api.Server {
		t.Helper()
		return decodeSQLiteResponse[api.Server](t, browser.request(http.MethodPost, path+"/servers", api.ServerCreateRequest{
			Name: name,
			Connection: api.ServerConnectionConfiguration{
				Provider: "powerdns-authoritative",
				Settings: &map[string]string{"base_url": os.Getenv("IZENA_PDNS_URL")},
				Secrets:  &map[string]string{"api_key": os.Getenv("IZENA_PDNS_API_KEY")},
			},
		}, csrf, http.StatusCreated))
	}
	good, invalid := create("Healthy"), create("Saved legacy URL")
	stop()

	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.NewPool(cfg.DatabaseURL(), cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.WithoutCancel(t.Context())) })
	const invalidURL = "http://a\u200d.example"
	if err := pool.UpdateServerBindings(t.Context(), map[uuid.UUID]db.ServerBinding{
		invalid.Id: {
			TargetKey: invalidURL + "\nlocalhost",
			Settings:  map[string]string{"base_url": invalidURL, "server_id": "localhost"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	startSQLiteApplication(t, browser.origin.Host)
	invalidPath := path + "/servers/" + invalid.Id.String()
	saved := decodeSQLiteResponse[api.Server](t, browser.request(http.MethodGet, invalidPath, nil, "", http.StatusOK))
	if saved.LastTestStatus == nil || *saved.LastTestStatus != "failed" ||
		saved.LastTestCode == nil || *saved.LastTestCode != "invalid_server" || !saved.CredentialConfigured {
		t.Fatal("invalid saved registration did not retain its credentials and report invalid configuration")
	}
	browser.request(http.MethodGet, invalidPath+"/zones", nil, "", http.StatusServiceUnavailable)
	browser.request(http.MethodGet, path+"/servers/"+good.Id.String()+"/zones", nil, "", http.StatusOK)
	session := browser.session()
	grant := json.RawMessage(fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":"example.test."}]}`, session.UserId, invalid.Id))
	browser.request(http.MethodPost, path+"/grants", grant, session.CsrfToken, http.StatusBadRequest)
	browser.request(http.MethodDelete, invalidPath, nil, session.CsrfToken, http.StatusNoContent)
}

func TestPowerDNSApplication(t *testing.T) {
	pdnsURL, pdnsAPIKey := os.Getenv("IZENA_PDNS_URL"), os.Getenv("IZENA_PDNS_API_KEY")
	if pdnsURL == "" || pdnsAPIKey == "" {
		t.Fatal("IZENA_PDNS_URL and IZENA_PDNS_API_KEY must be set for PowerDNS integration")
	}
	dnsProvider, err := connectorhost.OpenBundled("izena-connector-powerdns.wasm", connectorhost.HTTPOptions{ActionTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := dnsProvider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dnsProvider.Close(context.WithoutCancel(t.Context())) })

	fixture := newEnvironmentHTTPFixture(t, dnsProvider)
	ctx, adminContext := fixture.ctx, fixture.adminContext
	adminPrincipal, member := fixture.adminPrincipal, fixture.member
	adminID, memberID := adminPrincipal.ID, member.ID
	authorization, pool, auditDB := fixture.authorization, fixture.pool, fixture.auditDB
	environmentService, serverService := fixture.environmentService, fixture.serverService
	dependencies := fixture.dependencies
	zoneService := dependencies.Zones
	do, doAs, assertAuditEvent := fixture.do, fixture.doAs, fixture.assertAuditEvent

	created := do(http.MethodPost, "/api/v1/environments", `{"name":"PowerDNS integration environment"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create environment status = %d", created.Code)
	}
	environment := decodeSQLiteResponse[api.Environment](t, created.Body.Bytes())
	parsedEnvironmentID, environmentID := uuid.UUID(environment.Id), environment.Id.String()
	t.Cleanup(func() { _ = environmentService.Delete(adminContext, adminPrincipal, parsedEnvironmentID) })
	fixtureOrigin, err := url.Parse(pdnsURL)
	if err != nil {
		t.Fatalf("parse PowerDNS fixture URL: %v", err)
	}
	var requestsMu sync.Mutex
	var requestMethods []string
	var lastUpstreamHost string
	var failingZone string
	var deleteFailure int
	proxy := httputil.NewSingleHostReverseProxy(fixtureOrigin)
	proxyServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestsMu.Lock()
		requestMethods = append(requestMethods, request.Method)
		lastUpstreamHost = request.Host
		status := 0
		if request.Method == http.MethodDelete && failingZone != "" && strings.HasSuffix(request.URL.Path, "/zones/"+failingZone) {
			status = deleteFailure
		}
		requestsMu.Unlock()
		if status != 0 {
			writer.WriteHeader(status)
			_, _ = writer.Write([]byte(`{"error":"simulated gateway failure"}`))
			return
		}
		proxy.ServeHTTP(writer, request)
	}))
	t.Cleanup(proxyServer.Close)
	fixtureClient, err := dnsProvider.Connect(connector.ConnectionConfig{
		Settings: map[string]string{"base_url": proxyServer.URL},
		Secrets:  map[string]string{"api_key": pdnsAPIKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	zoneName := "integration-" + uuid.New().String() + "."
	zoneCreate, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodPost, []string{"zones"}, []byte(fmt.Sprintf(`{"name":%q,"kind":"Native","nameservers":[%q]}`, zoneName, "ns1."+zoneName)))
	if err != nil {
		t.Fatalf("create fixture zone: %v", err)
	}
	if zoneCreate.StatusCode != http.StatusCreated && zoneCreate.StatusCode != http.StatusOK {
		t.Fatalf("create fixture zone status = %d", zoneCreate.StatusCode)
	}
	t.Cleanup(func() {
		_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", zoneName}, nil)
	})
	siblingZone := "sibling-" + uuid.NewString() + "."
	if response, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodPost, []string{"zones"}, []byte(fmt.Sprintf(`{"name":%q,"kind":"Native","nameservers":[%q]}`, siblingZone, "ns1."+siblingZone))); err != nil || response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		t.Fatalf("create sibling fixture zone: response=%+v error=%v", response, err)
	}
	t.Cleanup(func() {
		_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", siblingZone}, nil)
	})
	missingServers := "/api/v1/environments/" + uuid.NewString() + "/servers"
	if response := do(http.MethodGet, missingServers, ""); response.Code != http.StatusNotFound {
		t.Fatalf("list servers in missing environment: %d, want 404", response.Code)
	}
	catalog := do(http.MethodGet, "/api/v1/server-providers", "")
	var providers []api.ServerProvider
	if catalog.Code != http.StatusOK || json.Unmarshal(catalog.Body.Bytes(), &providers) != nil ||
		len(providers) != 1 || providers[0].Id != "powerdns-authoritative" {
		t.Fatalf("provider catalog status = %d, providers = %d", catalog.Code, len(providers))
	}
	var credentialField *api.ServerProviderField
	for i := range providers[0].Fields {
		if providers[0].Fields[i].Key == "api_key" {
			credentialField = &providers[0].Fields[i]
		}
	}
	if credentialField == nil || !credentialField.Secret || !credentialField.WriteOnly ||
		!credentialField.Editable || credentialField.DefaultValue != nil {
		t.Fatal("provider catalog did not describe a write-only editable credential")
	}
	serversPath := "/api/v1/environments/" + environmentID + "/servers"
	for _, body := range []string{
		`{"name":"invalid","connection":{"provider":"unknown"}}`,
		`{"name":"invalid","connection":{"provider":"powerdns-authoritative","settings":{"base_url":"https://dns.example.test","api_key":"fixture-only"}}}`,
		`{"name":"invalid","base_url":"https://dns.example.test","connection":{"provider":"powerdns-authoritative"}}`,
	} {
		if rejected := do(http.MethodPost, serversPath, body); rejected.Code != http.StatusBadRequest {
			t.Fatalf("invalid provider configuration status = %d, want 400", rejected.Code)
		}
	}
	serverBody := fmt.Sprintf(`{"name":"fixture","connection":{"provider":"powerdns-authoritative","settings":{"base_url":%q},"secrets":{"api_key":%q}}}`, proxyServer.URL, pdnsAPIKey)
	legacyBody := fmt.Sprintf(`{"name":"fixture","base_url":%q,"server_id":"localhost","api_key":%q}`, proxyServer.URL, pdnsAPIKey)
	if response := do(http.MethodPost, serversPath, legacyBody); response.Code != http.StatusBadRequest {
		t.Fatalf("legacy server creation status = %d, want 400", response.Code)
	}
	if response := do(http.MethodPost, missingServers, serverBody); response.Code != http.StatusNotFound {
		t.Fatalf("create server in missing environment: %d, want 404", response.Code)
	}
	serverResponse := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers", serverBody)
	if serverResponse.Code != http.StatusCreated {
		t.Fatalf("create server status = %d; body = %s", serverResponse.Code, serverResponse.Body.String())
	}
	var createdServer struct {
		ID             string  `json:"id"`
		LastTestStatus *string `json:"last_test_status"`
	}
	if err := json.NewDecoder(serverResponse.Body).Decode(&createdServer); err != nil {
		t.Fatalf("decode server response: %v", err)
	}
	createdServerID, err := uuid.Parse(createdServer.ID)
	if err != nil {
		t.Fatalf("created server id = %q: %v", createdServer.ID, err)
	}
	if createdServer.ID == "" || createdServer.LastTestStatus == nil || *createdServer.LastTestStatus != "passed" {
		t.Fatalf("created server = %+v, want a passed initial connection test", createdServer)
	}
	assertAuditEvent(serverResponse, audit.ActionServerCreate)
	if response := do(http.MethodPatch, serversPath+"/"+createdServer.ID, `{"name":"changed","api_key":"request-only-placeholder"}`); response.Code != http.StatusBadRequest {
		t.Fatalf("legacy server update status = %d, want 400", response.Code)
	}
	// The same upstream port can be written with a leading zero.
	alias, err := url.Parse(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	alias.Host = net.JoinHostPort(alias.Hostname(), "0"+alias.Port())
	otherServer, err := serverService.Create(adminContext, adminPrincipal, parsedEnvironmentID, server.CreateInput{
		Name: "same-zone-other-connection", Connection: server.ProviderConfiguration{
			Provider: "powerdns-authoritative", Settings: map[string]string{"base_url": alias.String()},
			Secrets: map[string]string{"api_key": pdnsAPIKey},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	primaryRegistration, err := pool.ServerByID(ctx, createdServerID)
	if err != nil {
		t.Fatal(err)
	}
	aliasRegistration, err := pool.ServerByID(ctx, otherServer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if aliasRegistration.TargetKey != primaryRegistration.TargetKey {
		t.Fatal("equivalent PowerDNS URLs produced different persisted target keys")
	}
	memberPrincipal := authz.User(memberID)
	selectedTarget := authz.ZoneTarget{ServerID: createdServerID, ZoneID: zoneName}
	grantPath := "/api/v1/environments/" + environmentID + "/grants"
	createGrant := do(http.MethodPost, grantPath, fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"admin","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":%q}]}`, memberID.String(), createdServer.ID, zoneName))
	if createGrant.Code != http.StatusCreated {
		t.Fatalf("create selected-zone grant through public API = %d, want 201; %s", createGrant.Code, createGrant.Body.String())
	}
	assertAuditEvent(createGrant, audit.ActionEnvironmentGrantCreate)
	var auditedPrincipalName string
	if err := auditDB.QueryRowContext(ctx, "select details->>'user_name' from audit_events where request_id = $1 and action = $2", createGrant.Header().Get(httpserver.RequestIDHeader), audit.ActionEnvironmentGrantCreate).Scan(&auditedPrincipalName); err != nil || auditedPrincipalName != member.DisplayName {
		t.Fatalf("created grant audit name = %q, err = %v", auditedPrincipalName, err)
	}
	listGrants := do(http.MethodGet, grantPath, "")
	var publicGrants []api.EnvironmentGrant
	if listGrants.Code != http.StatusOK {
		t.Fatalf("list grants = %d", listGrants.Code)
	}
	if err := json.Unmarshal(listGrants.Body.Bytes(), &publicGrants); err != nil {
		t.Fatal(err)
	}
	foundPair := false
	for _, grant := range publicGrants {
		if grant.PrincipalId.String() == memberID.String() && grant.Scope == api.SelectedZones && len(grant.ZoneTargets) == 1 && grant.ZoneTargets[0].ServerId == selectedTarget.ServerID && grant.ZoneTargets[0].ZoneId == zoneName {
			foundPair = true
		}
	}
	if !foundPair {
		t.Fatal("public grant listing lost the selected server/zone pair")
	}
	t.Cleanup(func() {
		_ = authorization.ChangeEnvironmentGrant(ctx, memberPrincipal, authz.RelationAdmin, "", parsedEnvironmentID, []authz.ZoneTarget{selectedTarget}, nil)
	})
	discoveryServerPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID
	capabilitiesPath := discoveryServerPath + "/capabilities"
	discovery := do(http.MethodGet, capabilitiesPath, "")
	var discovered api.ServerCapabilities
	if discovery.Code != http.StatusOK || json.Unmarshal(discovery.Body.Bytes(), &discovered) != nil ||
		discovered.Provider != "powerdns-authoritative" || len(discovered.ZoneKinds) != 3 || discovered.CustomRecordTypes {
		t.Fatalf("server capabilities = %d, %+v", discovery.Code, discovered)
	}
	if response := doAs(memberPrincipal, http.MethodGet, capabilitiesPath, ""); response.Code != http.StatusNotFound {
		t.Fatalf("selected-zone principal server capabilities = %d, want 404", response.Code)
	}
	selectedPath := discoveryServerPath + "/zones/" + zoneName
	var selectedZone api.Zone
	if response := doAs(memberPrincipal, http.MethodGet, selectedPath, ""); response.Code != http.StatusOK ||
		json.Unmarshal(response.Body.Bytes(), &selectedZone) != nil || selectedZone.Capabilities == nil ||
		!selectedZone.Capabilities.Dnssec.Inspect || !selectedZone.Capabilities.ViewSoa || len(selectedZone.Capabilities.RecordTypes) == 0 {
		t.Fatalf("selected zone read = %d, capabilities = %+v", response.Code, selectedZone.Capabilities)
	}
	siblingPath := discoveryServerPath + "/zones/" + siblingZone
	if response := do(http.MethodPut, siblingPath+"/dnssec", `{"enabled":true}`); response.Code != http.StatusOK {
		t.Fatalf("enable signing in fixture zone = %d; %s", response.Code, response.Body.String())
	}
	inventory := do(http.MethodGet, discoveryServerPath+"/zones", "")
	if inventory.Code != http.StatusOK {
		t.Fatalf("zone inventory = %d; %s", inventory.Code, inventory.Body.String())
	}
	signing := make(map[string]*bool)
	for _, zone := range decodeSQLiteResponse[api.ZonePage](t, inventory.Body.Bytes()).Items {
		signing[zone.Id] = zone.Dnssec
	}
	if signing[zoneName] == nil || *signing[zoneName] || signing[siblingZone] == nil || !*signing[siblingZone] {
		t.Fatal("zone inventory did not distinguish signed and unsigned fixture zones")
	}
	signed := do(http.MethodGet, siblingPath, "")
	if signed.Code != http.StatusOK {
		t.Fatalf("signed zone detail = %d; %s", signed.Code, signed.Body.String())
	}
	signedZone := decodeSQLiteResponse[api.Zone](t, signed.Body.Bytes())
	if signedZone.DnssecDetails == nil || !signedZone.DnssecDetails.Enabled || signedZone.PublishedRrsets == nil ||
		!slices.ContainsFunc(*signedZone.PublishedRrsets, func(rrset api.PublishedRRset) bool {
			return rrset.Name == siblingZone && rrset.Type == "DNSKEY" && len(rrset.Records) > 0
		}) {
		t.Fatal("signed zone detail did not include public DNSKEY records")
	}
	// Parent reads and standard inventories expose only the granted hierarchy.
	assertHierarchy := func(t *testing.T, request func(string) *httptest.ResponseRecorder, serverCount int, serverRole, zoneRole string, exactZone bool) {
		t.Helper()
		for _, path := range []string{"/api/v1/environments/" + environmentID, "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID} {
			response := request(path)
			if response.Code != http.StatusOK {
				t.Fatalf("ancestor GET %s = %d; %s", path, response.Code, response.Body.String())
			}
		}
		environmentList := request("/api/v1/environments?limit=1")
		var visibleEnvironments api.EnvironmentPage
		if environmentList.Code != http.StatusOK {
			t.Fatalf("environment discovery = %d; %s", environmentList.Code, environmentList.Body.String())
		}
		if err := json.Unmarshal(environmentList.Body.Bytes(), &visibleEnvironments); err != nil {
			t.Fatal(err)
		}
		if visibleEnvironments.Total != 1 || len(visibleEnvironments.Items) != 1 || visibleEnvironments.Items[0].Id.String() != environmentID {
			t.Fatalf("environment discovery leaked siblings or lost parent: %+v", visibleEnvironments)
		}
		response := request("/api/v1/environments/" + environmentID + "/servers?limit=1")
		var servers api.ServerPage
		if response.Code != http.StatusOK {
			t.Fatalf("server discovery = %d; %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &servers); err != nil {
			t.Fatal(err)
		}
		if servers.Total != int64(serverCount) || len(servers.Items) != 1 {
			t.Fatalf("filtered server page = %+v, want one row of %d", servers, serverCount)
		}
		serverRead := request("/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID)
		var parent api.Server
		if err := json.Unmarshal(serverRead.Body.Bytes(), &parent); err != nil {
			t.Fatal(err)
		}
		if serverRole == "" && parent.Role != nil || serverRole != "" && (parent.Role == nil || string(*parent.Role) != serverRole) {
			t.Fatalf("parent server role = %v, want %q", parent.Role, serverRole)
		}
		response = request("/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID + "/zones")
		var zones api.ZonePage
		if response.Code != http.StatusOK {
			t.Fatalf("zone discovery = %d; %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &zones); err != nil {
			t.Fatal(err)
		}
		found, foundSibling := false, false
		for _, zone := range zones.Items {
			if zone.Id == siblingZone {
				foundSibling = true
			}
			if zone.Id == zoneName {
				found = true
				if zone.Role == nil || string(*zone.Role) != zoneRole {
					t.Fatalf("zone effective role = %v, want %s", zone.Role, zoneRole)
				}
			}
		}
		if !found || exactZone && len(zones.Items) != 1 || !exactZone && !foundSibling {
			t.Fatalf("zone discovery = %+v, exact=%t", zones, exactZone)
		}
		response = request(selectedPath)
		var selected api.Zone
		if response.Code != http.StatusOK {
			t.Fatalf("selected zone read = %d; %s", response.Code, response.Body.String())
		}
		if err := json.Unmarshal(response.Body.Bytes(), &selected); err != nil {
			t.Fatal(err)
		}
		if selected.Role == nil || string(*selected.Role) != zoneRole {
			t.Fatalf("selected zone role = %v, want %s", selected.Role, zoneRole)
		}
		if serverCount == 1 {
			response = request("/api/v1/environments/" + environmentID + "/servers?limit=1&offset=1")
			if response.Code != http.StatusOK {
				t.Fatalf("filtered server offset = %d; %s", response.Code, response.Body.String())
			}
			if err := json.Unmarshal(response.Body.Bytes(), &servers); err != nil {
				t.Fatal(err)
			}
			if servers.Total != 1 || len(servers.Items) != 0 {
				t.Fatalf("filtered server offset leaked a sibling: %+v", servers)
			}
			if response = request("/api/v1/environments/" + environmentID + "/servers/" + otherServer.ID.String()); response.Code != http.StatusForbidden && response.Code != http.StatusNotFound {
				t.Fatalf("sibling server = %d, want denied", response.Code)
			}
		}
	}
	assertHierarchy(t, func(path string) *httptest.ResponseRecorder {
		return doAs(memberPrincipal, http.MethodGet, path, "")
	}, 1, "", "admin", true)
	for _, scope := range []struct {
		name             string
		serverID, zoneID string
		serverCount      int
		serverRole       string
	}{
		{name: "environment", serverCount: 2, serverRole: "viewer"},
		{name: "server", serverID: createdServer.ID, serverCount: 1, serverRole: "viewer"},
		{name: "zone", serverID: createdServer.ID, zoneID: zoneName, serverCount: 1},
	} {
		t.Run("personal credential "+scope.name, func(t *testing.T) {
			credential := adminPrincipal
			credential.CredentialID = uuid.New()
			grant := db.CredentialGrant{EnvironmentID: uuid.MustParse(environmentID), Role: string(authz.RelationViewer)}
			if scope.serverID != "" {
				grant.ServerID = new(uuid.MustParse(scope.serverID))
			}
			if scope.zoneID != "" {
				grant.ZoneID = &scope.zoneID
			}
			tokenID := credential.CredentialID
			if err := pool.CreateAPIToken(ctx, db.APITokenRecord{Status: db.APITokenActive, ID: tokenID, UserID: adminID, Name: "scoped", CreatedAt: time.Now(), Grants: []db.CredentialGrant{grant}}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pool.DeleteAPIToken(ctx, tokenID) })
			deps := dependencies
			deps.Bearer = securityTestBearer{principal: credential}
			app := newHTTPServer(&config.Config{PublicURL: "http://izena.test"}, ctx, deps)
			assertHierarchy(t, func(path string) *httptest.ResponseRecorder {
				request := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://izena.test"+path, nil)
				request.Header.Set("Authorization", "Bearer integration-credential")
				response := httptest.NewRecorder()
				app.Handler.ServeHTTP(response, request)
				return response
			}, scope.serverCount, scope.serverRole, "viewer", scope.zoneID != "")
		})
	}
	requestsMu.Lock()
	beforeWrongConnection := len(requestMethods)
	requestsMu.Unlock()
	otherPath := "/api/v1/environments/" + environmentID + "/servers/" + otherServer.ID.String() + "/zones/" + zoneName
	for _, operation := range []struct{ method, suffix, body string }{
		{http.MethodGet, "", ""},
		{http.MethodPatch, "", `{"kind":"primary"}`},
		{http.MethodDelete, "", ""},
		{http.MethodGet, "/dnssec", ""},
		{http.MethodPost, "/actions/notify", ""},
	} {
		response := doAs(memberPrincipal, operation.method, otherPath+operation.suffix, operation.body)
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s on wrong connection = %d, want 403", operation.method+operation.suffix, response.Code)
		}
	}
	requestsMu.Lock()
	wrongConnectionCalls := len(requestMethods) - beforeWrongConnection
	requestsMu.Unlock()
	if wrongConnectionCalls != 0 {
		t.Fatalf("denied connection made %d upstream calls", wrongConnectionCalls)
	}
	deleteGrant := do(http.MethodDelete, grantPath+"/user/"+memberID.String()+"/admin", "")
	if deleteGrant.Code != http.StatusNoContent {
		t.Fatalf("delete selected grant through public API = %d, want 204", deleteGrant.Code)
	}
	t.Run("zone deletion retires grants on other registrations", func(t *testing.T) {
		registry, err := server.NewRegistry(dnsProvider)
		if err != nil {
			t.Fatal(err)
		}
		// This Unicode host maps to the loopback fixture under IDNA lookup.
		// Exercise saved bindings from both before and after the key-only refresh.
		legacyAlias := *alias
		legacyAlias.Host = net.JoinHostPort("１２７。０。０。１", alias.Port())
		legacySettings := maps.Clone(aliasRegistration.Settings)
		legacySettings["base_url"] = legacyAlias.String()
		for _, key := range []string{legacyAlias.String() + "\n" + legacySettings["server_id"], primaryRegistration.TargetKey} {
			if err := pool.UpdateServerBindings(ctx, map[uuid.UUID]db.ServerBinding{
				aliasRegistration.ID: {TargetKey: key, Settings: legacySettings},
			}); err != nil {
				t.Fatal(err)
			}
			saved, err := pool.ServerByID(ctx, aliasRegistration.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := registry.RefreshBindings(ctx, pool); err != nil {
				t.Fatal(err)
			}
			refreshed, err := pool.ServerByID(ctx, saved.ID)
			if err != nil {
				t.Fatal(err)
			}
			if refreshed.TargetKey != primaryRegistration.TargetKey || !maps.Equal(refreshed.Settings, primaryRegistration.Settings) ||
				!refreshed.ConfigurationUpdatedAt.After(saved.ConfigurationUpdatedAt) {
				t.Fatal("refresh did not save the canonical endpoint and target key together")
			}
		}

		name := "alias-delete-" + uuid.NewString() + "."
		nameservers := []string{"ns1." + name}
		zone, err := zoneService.CreateZone(adminContext, adminPrincipal, parsedEnvironmentID, createdServerID, dns.ZoneCreateInput{
			Name: name, Kind: "native", Settings: map[string][]string{"nameservers": nameservers},
		})
		if err != nil {
			t.Fatal(err)
		}
		aliasZonePath := serversPath + "/" + otherServer.ID.String() + "/zones/" + zone.ID
		if response := do(http.MethodGet, aliasZonePath, ""); response.Code != http.StatusOK {
			t.Fatalf("read zone through refreshed alias = %d, want 200", response.Code)
		}
		requestsMu.Lock()
		gotHost := lastUpstreamHost
		requestsMu.Unlock()
		if wantHost := strings.TrimPrefix(proxyServer.URL, "http://"); gotHost != wantHost {
			t.Fatalf("refreshed alias sent HTTP Host %q, want %q", gotHost, wantHost)
		}
		t.Cleanup(func() {
			_ = zoneService.DeleteZone(adminContext, adminPrincipal, parsedEnvironmentID, createdServerID, zone.ID)
		})
		targets := []authz.ZoneTarget{
			{ServerID: createdServerID, ZoneID: zone.ID},
			{ServerID: otherServer.ID, ZoneID: zone.ID},
		}
		if err := authorization.ChangeEnvironmentGrant(ctx, memberPrincipal, "", authz.RelationOperator, parsedEnvironmentID, nil, targets); err != nil {
			t.Fatal(err)
		}
		response := do(http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+zone.ID, "")
		if response.Code != http.StatusNoContent {
			t.Fatalf("zone deletion = %d, body = %s", response.Code, response.Body.String())
		}
		grants, err := authorization.ReadEnvironmentGrants(ctx, parsedEnvironmentID, memberPrincipal)
		if err != nil || len(grants) != 0 {
			t.Fatalf("deleted zone grants = %v, %v", grants, err)
		}
	})
	if err := serverService.Delete(adminContext, adminPrincipal, parsedEnvironmentID, otherServer.ID); err != nil {
		t.Fatal(err)
	}
	zoneListResponse := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones", "")
	if zoneListResponse.Code != http.StatusOK || !strings.Contains(zoneListResponse.Body.String(), zoneName) {
		t.Fatalf("list zones status = %d; body = %s", zoneListResponse.Code, zoneListResponse.Body.String())
	}
	zoneResponse := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+zoneName, "")
	if zoneResponse.Code != http.StatusOK || !strings.Contains(zoneResponse.Body.String(), `"rrsets"`) {
		t.Fatalf("get zone status = %d; body = %s", zoneResponse.Code, zoneResponse.Body.String())
	}
	mutationNative := "mutation-native-" + uuid.New().String() + "."
	mutationPrimary := "mutation-primary-" + uuid.New().String() + "."
	mutationSecondary := "mutation-secondary-" + uuid.New().String() + "."
	mutationZones := []string{mutationNative, mutationPrimary, mutationSecondary}
	t.Cleanup(func() {
		for _, name := range mutationZones {
			_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", name}, nil)
		}
	})
	createMutationZone := func(name, kind, nameservers string) *httptest.ResponseRecorder {
		t.Helper()
		key := "nameservers"
		if kind == "secondary" {
			key = "transfer_primaries"
		}
		response := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones", fmt.Sprintf(`{"name":%q,"kind":%q,"settings":{%q:[%q]}}`, name, kind, key, nameservers))
		if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), name) || !strings.Contains(response.Body.String(), fmt.Sprintf(`"kind":%q`, kind)) {
			t.Fatalf("create %s zone status = %d; body = %s", kind, response.Code, response.Body.String())
		}
		assertAuditEvent(response, audit.ActionZoneCreate)
		return response
	}
	createMutationZone(mutationNative, "native", "ns1."+mutationNative)
	var nativeCreateAuditCount int
	if err := auditDB.QueryRowContext(ctx, "select count(*) from audit_events where server_id = $1 and action = $2 and resource_id = $3", createdServerID, audit.ActionZoneCreate, mutationNative).Scan(&nativeCreateAuditCount); err != nil {
		t.Fatalf("count native zone audit events: %v", err)
	}
	if nativeCreateAuditCount != 1 {
		t.Fatalf("native zone audit events = %d, want exactly one service-owned event", nativeCreateAuditCount)
	}
	createMutationZone(mutationPrimary, "primary", "ns1."+mutationPrimary)
	createMutationZone(mutationSecondary, "secondary", "192.0.2.53")
	for _, target := range []struct{ id, kind string }{{mutationNative, "Native"}, {mutationPrimary, "Master"}, {mutationSecondary, "Slave"}} {
		requestsMu.Lock()
		before := len(requestMethods)
		requestsMu.Unlock()
		response := do(http.MethodPatch, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+target.id, `{"kind":"secondary"}`)
		if target.id == mutationSecondary {
			if response.Code != http.StatusOK {
				t.Fatalf("keep secondary = %d", response.Code)
			}
		} else if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "requires transfer primaries") {
			t.Fatalf("kind-only secondary conversion = %d, want documented rejection", response.Code)
		}
		if target.id == mutationSecondary {
			assertAuditEvent(response, audit.ActionZoneUpdate)
		} else {
			var status, errorCode string
			if err := auditDB.QueryRowContext(ctx, "select status, error_code from audit_events where request_id = $1 and action = $2", response.Header().Get(httpserver.RequestIDHeader), audit.ActionZoneUpdate).Scan(&status, &errorCode); err != nil || status != string(audit.StatusFailed) || errorCode != "dns_provider_unsupported" {
				t.Fatalf("rejected transition audit status/code = %q/%q, %v", status, errorCode, err)
			}
		}
		requestsMu.Lock()
		for _, method := range requestMethods[before:] {
			if method != http.MethodGet {
				t.Errorf("secondary kind-only operation made upstream %s", method)
			}
		}
		requestsMu.Unlock()
		upstream, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodGet, []string{"zones", target.id}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var authoritative struct {
			Kind    string   `json:"kind"`
			Masters []string `json:"masters"`
		}
		if err := json.Unmarshal(upstream.Body, &authoritative); err != nil {
			t.Fatal(err)
		}
		if authoritative.Kind != target.kind {
			t.Fatalf("upstream kind = %s, want %s", authoritative.Kind, target.kind)
		}
		if target.id == mutationSecondary && (len(authoritative.Masters) != 1 || authoritative.Masters[0] != "192.0.2.53") {
			t.Fatal("unchanged secondary lost transfer primaries")
		}
	}
	rrsetName := "www." + mutationNative
	neighborRRsetName := "txt." + mutationNative
	replaceRRsetPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID + "/zones/" + mutationNative + "/rrsets"
	firstReplacement := fmt.Sprintf(`{"name":%q,"type":"A","ttl":300,"records":[{"content":"192.0.2.1"},{"content":"192.0.2.2"}],"comments":[]}`, rrsetName)
	if response := do(http.MethodPut, replaceRRsetPath, firstReplacement); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ttl":300`) {
		t.Fatalf("first RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetReplace)
	}
	neighborReplacement := fmt.Sprintf(`{"name":%q,"type":"TXT","ttl":300,"records":[{"content":"\"neighbor\""}],"comments":[]}`, neighborRRsetName)
	if response := do(http.MethodPut, replaceRRsetPath, neighborReplacement); response.Code != http.StatusOK {
		t.Fatalf("neighbor RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetReplace)
	}
	secondReplacement := fmt.Sprintf(`{"name":%q,"type":"A","ttl":120,"records":[{"content":"192.0.2.2"}],"comments":[]}`, rrsetName)
	if response := do(http.MethodPut, replaceRRsetPath, secondReplacement); response.Code != http.StatusOK {
		t.Fatalf("second RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetReplace)
	}
	updatedZone := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, "")
	if updatedZone.Code != http.StatusOK {
		t.Fatalf("read replaced zone status = %d; body = %s", updatedZone.Code, updatedZone.Body.String())
	}
	var updatedZoneBody struct {
		RRsets []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			TTL     int64  `json:"ttl"`
			Records []struct {
				Content string `json:"content"`
			} `json:"records"`
		} `json:"rrsets"`
	}
	if err := json.Unmarshal(updatedZone.Body.Bytes(), &updatedZoneBody); err != nil {
		t.Fatalf("decode replaced zone: %v", err)
	}
	var foundA, foundTXT bool
	for _, rrset := range updatedZoneBody.RRsets {
		switch {
		case rrset.Name == rrsetName && rrset.Type == "A":
			foundA = true
			if rrset.TTL != 120 || len(rrset.Records) != 1 || rrset.Records[0].Content != "192.0.2.2" {
				t.Fatalf("replaced A RRset = %+v", rrset)
			}
		case rrset.Name == neighborRRsetName && rrset.Type == "TXT":
			foundTXT = true
		}
	}
	if !foundA || !foundTXT {
		t.Fatalf("zone RRsets = %+v, want replaced A and neighboring TXT", updatedZoneBody.RRsets)
	}
	unauthorized := authz.User(memberID)
	requestsMu.Lock()
	requestCountBeforeUnauthorizedRRsetReplace := len(requestMethods)
	requestsMu.Unlock()
	// Zone checks deny before loading the target, unlike hidden server lookups.
	// A denial must not disclose existence or contact PowerDNS.
	if response := doAs(unauthorized, http.MethodPut, replaceRRsetPath, secondReplacement); response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized RRset replacement status = %d; body = %s", response.Code, response.Body.String())
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetReplace {
		t.Fatalf("unauthorized RRset replacement made PowerDNS calls: before=%d after=%d", requestCountBeforeUnauthorizedRRsetReplace, len(requestMethods))
	}
	requestsMu.Unlock()
	if conflict := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones", fmt.Sprintf(`{"name":%q,"kind":"native"}`, mutationNative)); conflict.Code != http.StatusConflict {
		t.Fatalf("duplicate zone status = %d; body = %s", conflict.Code, conflict.Body.String())
	}
	updatedMutationZone := do(http.MethodPatch, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, `{"kind":"primary"}`)
	if updatedMutationZone.Code != http.StatusOK || !strings.Contains(updatedMutationZone.Body.String(), `"kind":"primary"`) {
		t.Fatalf("update zone status = %d; body = %s", updatedMutationZone.Code, updatedMutationZone.Body.String())
	}
	assertAuditEvent(updatedMutationZone, audit.ActionZoneUpdate)
	requestsMu.Lock()
	requestCountBeforeUnauthorizedDelete := len(requestMethods)
	requestsMu.Unlock()
	if response := doAs(unauthorized, http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, ""); response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized delete status = %d; body = %s", response.Code, response.Body.String())
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedDelete {
		t.Fatalf("unauthorized delete made PowerDNS calls: before=%d after=%d", requestCountBeforeUnauthorizedDelete, len(requestMethods))
	}
	requestsMu.Unlock()
	requestsMu.Lock()
	requestCountBeforeUnauthorizedRRsetDelete := len(requestMethods)
	requestsMu.Unlock()
	if response := doAs(unauthorized, http.MethodDelete, replaceRRsetPath+"?name="+url.QueryEscape(rrsetName)+"&type=A", ""); response.Code != http.StatusForbidden {
		t.Fatalf("unauthorized RRset delete status = %d; body = %s", response.Code, response.Body.String())
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetDelete {
		t.Fatalf("unauthorized RRset delete made PowerDNS calls: before=%d after=%d", requestCountBeforeUnauthorizedRRsetDelete, len(requestMethods))
	}
	requestsMu.Unlock()
	for _, operation := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/rrsets", secondReplacement},
		{http.MethodDelete, "", ""},
		{http.MethodDelete, "/rrsets?name=" + url.QueryEscape(rrsetName) + "&type=A", ""},
	} {
		missingPath := "/api/v1/environments/" + environmentID + "/servers/" + uuid.NewString() + "/zones/missing.example." + operation.path
		if response := doAs(unauthorized, operation.method, missingPath, operation.body); response.Code != http.StatusForbidden {
			t.Fatalf("unauthorized missing-target mutation status = %d, want the same denial as an existing target", response.Code)
		}
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetDelete {
		t.Fatalf("unauthorized missing-target mutations contacted PowerDNS")
	}
	requestsMu.Unlock()
	otherEnvironment, err := environmentService.Create(adminContext, adminPrincipal, "Other mutation environment")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = environmentService.Delete(adminContext, adminPrincipal, otherEnvironment.ID) })
	for _, target := range []struct {
		name          string
		environmentID string
		serverID      string
	}{
		{"missing server", environmentID, uuid.NewString()},
		{"cross-environment server", otherEnvironment.ID.String(), createdServer.ID},
	} {
		for _, operation := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodDelete, "/rrsets?name=" + url.QueryEscape(rrsetName) + "&type=A", ""},
			{http.MethodPatch, "", `{"kind":"native"}`},
		} {
			t.Run(target.name+"/"+operation.method, func(t *testing.T) {
				path := "/api/v1/environments/" + target.environmentID + "/servers/" + target.serverID + "/zones/" + mutationNative + operation.path
				if response := do(operation.method, path, operation.body); response.Code != http.StatusNotFound {
					t.Fatalf("mutation status = %d; body = %s, want 404", response.Code, response.Body.String())
				}
			})
		}
	}
	requestsMu.Lock()
	if len(requestMethods) != requestCountBeforeUnauthorizedRRsetDelete {
		t.Fatalf("missing or cross-environment server mutations contacted PowerDNS")
	}
	requestsMu.Unlock()
	if response := do(http.MethodDelete, replaceRRsetPath+"?name="+url.QueryEscape(rrsetName)+"&type=A", ""); response.Code != http.StatusNoContent {
		t.Fatalf("RRset delete status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetDelete)
	}
	if response := do(http.MethodDelete, replaceRRsetPath+"?name="+url.QueryEscape(rrsetName)+"&type=A", ""); response.Code != http.StatusNoContent {
		t.Fatalf("repeated RRset delete status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionRRsetDelete)
	}
	deletedRRsetZone := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+mutationNative, "")
	if deletedRRsetZone.Code != http.StatusOK || strings.Contains(deletedRRsetZone.Body.String(), `"name":"`+rrsetName+`"`) || !strings.Contains(deletedRRsetZone.Body.String(), `"name":"`+neighborRRsetName+`"`) {
		t.Fatalf("zone after RRset delete status = %d; body = %s", deletedRRsetZone.Code, deletedRRsetZone.Body.String())
	}
	recoveryZone := "recovery-" + uuid.NewString() + "."
	createMutationZone(recoveryZone, "native", "ns1."+recoveryZone)
	t.Cleanup(func() {
		_, _ = requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodDelete, []string{"zones", recoveryZone}, nil)
	})
	recoveryPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID + "/zones/" + recoveryZone
	recoveryTarget := authz.ZoneTarget{ServerID: createdServerID, ZoneID: recoveryZone}
	t.Cleanup(func() {
		_ = authorization.ChangeEnvironmentGrant(ctx, memberPrincipal, authz.RelationOperator, "", parsedEnvironmentID, []authz.ZoneTarget{recoveryTarget}, nil)
	})
	if err := authorization.ChangeEnvironmentGrant(ctx, memberPrincipal, "", authz.RelationOperator, parsedEnvironmentID, nil, []authz.ZoneTarget{recoveryTarget}); err != nil {
		t.Fatal(err)
	}
	requestsMu.Lock()
	failingZone, deleteFailure = recoveryZone, http.StatusServiceUnavailable
	requestsMu.Unlock()
	response := do(http.MethodDelete, recoveryPath, "")
	requestsMu.Lock()
	failingZone, deleteFailure = "", 0
	requestsMu.Unlock()
	if response.Code != http.StatusBadGateway {
		t.Fatalf("upstream deletion failure = %d, want 502", response.Code)
	}
	if denied := doAs(memberPrincipal, http.MethodGet, recoveryPath, ""); denied.Code != http.StatusForbidden {
		t.Fatalf("failed deletion left selected-zone access active: %d", denied.Code)
	}
	if _, err := fixtureClient.GetZone(ctx, recoveryZone); err != nil {
		t.Fatalf("fault did not retain upstream zone: %v", err)
	}
	if response := do(http.MethodDelete, recoveryPath, ""); response.Code != http.StatusNoContent {
		t.Fatalf("delete retained upstream zone = %d, want 204", response.Code)
	}
	if _, err := fixtureClient.GetZone(ctx, recoveryZone); !errors.Is(err, connector.ErrNotFound) {
		t.Fatalf("zone should actually be gone: %v", err)
	}
	if role, err := authorization.ResourceRole(ctx, memberPrincipal, authz.Zone(parsedEnvironmentID, recoveryTarget), authz.RelationViewer); err != nil || role != "" {
		t.Fatalf("deleted zone regained stale grants: %q, %v", role, err)
	}
	for _, name := range mutationZones {
		deletedMutationZone := do(http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+name, "")
		if deletedMutationZone.Code != http.StatusNoContent {
			t.Fatalf("delete zone %s status = %d; body = %s", name, deletedMutationZone.Code, deletedMutationZone.Body.String())
		}
		assertAuditEvent(deletedMutationZone, audit.ActionZoneDelete)
		var auditedZoneName string
		if err := auditDB.QueryRowContext(ctx, "select details->>'zone_name' from audit_events where request_id = $1 and action = $2", deletedMutationZone.Header().Get(httpserver.RequestIDHeader), string(audit.ActionZoneDelete)).Scan(&auditedZoneName); err != nil || auditedZoneName != name {
			t.Fatalf("deleted zone audit name = %q, err=%v; want %q", auditedZoneName, err, name)
		}
		if deleted := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/zones/"+name, ""); deleted.Code != http.StatusNotFound {
			t.Fatalf("deleted zone %s lookup status = %d; body = %s", name, deleted.Code, deleted.Body.String())
		}
	}
	if response := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers", ""); response.Code != http.StatusOK {
		t.Fatalf("list servers status = %d; body = %s", response.Code, response.Body.String())
	}
	serverPath := "/api/v1/environments/" + environmentID + "/servers/" + createdServer.ID
	for _, patch := range []string{`{"base_url":"https://different.example.test","api_key":"replacement"}`, `{"server_id":"other"}`} {
		if response := do(http.MethodPatch, serverPath, patch); response.Code != http.StatusBadRequest {
			t.Fatalf("replace connection target = %d %s; want 400", response.Code, response.Body.String())
		}
	}
	if response := do(http.MethodPost, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID+"/test", ""); response.Code != http.StatusOK {
		t.Fatalf("test server status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionServerTest)
	}
	if response := do(http.MethodPatch, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, fmt.Sprintf(`{"connection":{"provider":"powerdns-authoritative","secrets":{"api_key":%q}}}`, pdnsAPIKey)); response.Code != http.StatusOK {
		t.Fatalf("rotate server key status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionServerUpdate)
	}
	readServer := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, "")
	if readServer.Code != http.StatusOK {
		t.Fatal("read server after key rotation failed")
	}
	var publicServer map[string]json.RawMessage
	if err := json.Unmarshal(readServer.Body.Bytes(), &publicServer); err != nil {
		t.Fatal("invalid public server response")
	}
	if _, exposed := publicServer["api_key"]; exposed || strings.Contains(readServer.Body.String(), pdnsAPIKey) {
		t.Fatal("public server response exposed a PowerDNS credential")
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, memberPrincipal, "", authz.RelationViewer, parsedEnvironmentID, nil, nil); err != nil {
		t.Fatal(err)
	}
	revoke := do(http.MethodDelete, grantPath+"/user/"+memberID.String()+"/viewer", "")
	if revoke.Code != http.StatusNoContent {
		t.Fatalf("delete environment grant = %d; %s", revoke.Code, revoke.Body.String())
	}
	assertAuditEvent(revoke, audit.ActionEnvironmentGrantDelete)
	if err := auditDB.QueryRowContext(ctx, "select details->>'user_name' from audit_events where request_id = $1 and action = $2", revoke.Header().Get(httpserver.RequestIDHeader), audit.ActionEnvironmentGrantDelete).Scan(&auditedPrincipalName); err != nil || auditedPrincipalName != member.DisplayName {
		t.Fatalf("deleted grant audit name = %q, err = %v", auditedPrincipalName, err)
	}
	if err := authorization.ChangeEnvironmentGrant(ctx, memberPrincipal, "", authz.RelationAdmin, parsedEnvironmentID, nil, []authz.ZoneTarget{selectedTarget}); err != nil {
		t.Fatal(err)
	}
	beforeZones, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodGet, []string{"zones"}, nil)
	if err != nil {
		t.Fatalf("read fixture zones before server detach: %v", err)
	}
	requestsMu.Lock()
	requestCountBeforeDetach := len(requestMethods)
	requestsMu.Unlock()
	if response := do(http.MethodDelete, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, ""); response.Code != http.StatusNoContent {
		t.Fatalf("detach server status = %d; body = %s", response.Code, response.Body.String())
	} else {
		assertAuditEvent(response, audit.ActionServerDetach)
	}
	grants, err := authorization.ReadEnvironmentGrants(ctx, parsedEnvironmentID, memberPrincipal)
	if err != nil || len(grants) != 0 {
		t.Fatalf("detached connection retained selected-zone grants: %v, %v", grants, err)
	}
	removed, err := authorization.DeleteResourceGrants(ctx, authz.Server(parsedEnvironmentID, createdServerID))
	if err != nil || removed {
		t.Fatalf("detached connection left authorization data: %v", err)
	}
	requestsMu.Lock()
	detachRequests := append([]string(nil), requestMethods[requestCountBeforeDetach:]...)
	requestsMu.Unlock()
	for _, method := range detachRequests {
		if method != http.MethodGet {
			t.Fatalf("PowerDNS received %s during server detach; requests = %v", method, detachRequests)
		}
	}
	if response := do(http.MethodGet, "/api/v1/environments/"+environmentID+"/servers/"+createdServer.ID, ""); response.Code != http.StatusNotFound {
		t.Fatalf("get detached server status = %d; body = %s", response.Code, response.Body.String())
	}
	afterZones, err := requestPowerDNSFixture(ctx, proxyServer.URL, pdnsAPIKey, http.MethodGet, []string{"zones"}, nil)
	if err != nil {
		t.Fatalf("read fixture zones after server detach: %v", err)
	}
	if !bytes.Equal(beforeZones.Body, afterZones.Body) {
		t.Fatalf("fixture zones changed during server detach: before=%s after=%s", beforeZones.Body, afterZones.Body)
	}
	if response := do(http.MethodGet, "/api/v1/environments", ""); response.Code != http.StatusOK {
		t.Fatalf("list environments status = %d; body = %s", response.Code, response.Body.String())
	}
}

type powerDNSFixtureResponse struct {
	StatusCode int
	Body       []byte
}

func requestPowerDNSFixture(ctx context.Context, base, key, method string, parts []string, payload []byte) (powerDNSFixtureResponse, error) {
	endpoint := base + "/api/v1/servers/localhost"
	for _, part := range parts {
		endpoint += "/" + url.PathEscape(part)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return powerDNSFixtureResponse{}, err
	}
	request.Header.Set("X-API-Key", key)
	if len(payload) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return powerDNSFixtureResponse{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return powerDNSFixtureResponse{}, fmt.Errorf("PowerDNS fixture status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	return powerDNSFixtureResponse{StatusCode: response.StatusCode, Body: body}, err
}
