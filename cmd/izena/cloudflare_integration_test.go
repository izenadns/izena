//go:build integration && cloudflare

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/config"
)

func TestCloudflareApplication(t *testing.T) {
	token := strings.TrimSpace(os.Getenv("IZENA_CLOUDFLARE_API_TOKEN"))
	if token == "" {
		t.Skip("IZENA_CLOUDFLARE_API_TOKEN is unset")
	}
	accountID := strings.ToLower(strings.TrimSpace(os.Getenv("IZENA_CLOUDFLARE_ACCOUNT_ID")))
	zoneName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(os.Getenv("IZENA_CLOUDFLARE_ZONE"))), ".")
	if len(accountID) != 32 || zoneName == "" {
		t.Fatal("a live Cloudflare test requires IZENA_CLOUDFLARE_ACCOUNT_ID and IZENA_CLOUDFLARE_ZONE")
	}
	if _, err := hex.DecodeString(accountID); err != nil {
		t.Fatal("IZENA_CLOUDFLARE_ACCOUNT_ID must be a 32-character hexadecimal ID")
	}

	const email = "cloudflare-admin@example.test"
	password := rand.Text()
	var encryptionKey [32]byte
	if _, err := rand.Read(encryptionKey[:]); err != nil {
		t.Fatal("could not generate the temporary database encryption key")
	}
	database := url.URL{Scheme: "file", Path: t.TempDir()}
	t.Setenv(config.EnvDevMode, "true")
	t.Setenv(config.EnvDatabaseURL, database.String())
	t.Setenv(config.EnvEncryptionKeyFile, writeSQLiteTestFile(t, base64.StdEncoding.EncodeToString(encryptionKey[:])))
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "Cloudflare Integration Admin")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, writeSQLiteTestFile(t, password))
	t.Setenv(config.EnvBootstrapEnvironmentName, "Cloudflare integration")

	origin, _ := startSQLiteApplication(t, "127.0.0.1:0")
	browser := newSQLiteBrowser(t, origin)
	browser.login(email, password)
	csrf := browser.session().CsrfToken
	browser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": rand.Text()}, csrf, http.StatusNoContent)
	csrf = browser.session().CsrfToken
	environment := decodeSQLiteResponse[api.Environment](t, browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "Cloudflare fixtures"}, csrf, http.StatusCreated))
	environmentPath := "/api/v1/environments/" + environment.Id.String()
	server := decodeSQLiteResponse[api.Server](t, browser.request(http.MethodPost, environmentPath+"/servers", api.ServerCreateRequest{
		Name: "Cloudflare",
		Connection: api.ServerConnectionConfiguration{
			Provider: "cloudflare",
			Settings: &map[string]string{"account_id": accountID},
			Secrets:  &map[string]string{"token": token},
		},
	}, csrf, http.StatusCreated))
	serverPath := environmentPath + "/servers/" + server.Id.String()
	probe := decodeSQLiteResponse[api.ServerTestResult](t, browser.request(http.MethodPost, serverPath+"/test", nil, csrf, http.StatusOK))
	if probe.Status != "passed" {
		t.Fatal("the Cloudflare connection probe failed")
	}
	capabilities := decodeSQLiteResponse[api.ServerCapabilities](t, browser.request(http.MethodGet, serverPath+"/capabilities", nil, "", http.StatusOK))
	if capabilities.RecordModel == nil || *capabilities.RecordModel != api.ServerCapabilitiesRecordModelRecords {
		t.Fatal("Cloudflare did not report individual records")
	}

	zone := ensureCloudflareTestZone(t, browser, serverPath+"/zones", zoneName, csrf)
	zonePath := serverPath + "/zones/" + url.PathEscape(zone.Id)
	name := "izena-ci-" + strings.ToLower(rand.Text()) + "." + strings.TrimSuffix(zone.Name, ".") + "."
	readZone := func() api.Zone {
		return decodeSQLiteResponse[api.Zone](t, browser.request(http.MethodGet, zonePath, nil, "", http.StatusOK))
	}
	initial := readZone()
	if initial.Records == nil || initial.Capabilities == nil || initial.Capabilities.WriteRecords == nil || !*initial.Capabilities.WriteRecords {
		t.Fatal("the Cloudflare fixture zone does not support writing individual records")
	}
	previousIDs := make(map[string]struct{}, len(*initial.Records))
	for _, record := range *initial.Records {
		if strings.EqualFold(record.Name, name) {
			t.Fatal("the generated fixture owner already exists")
		}
		previousIDs[record.Id] = struct{}{}
	}

	fixtureIDs := make(map[string]struct{}, 2)
	recordPath := func(id string) string { return zonePath + "/records/" + url.PathEscape(id) }
	defer func() {
		for id := range fixtureIDs {
			response := browser.do(http.MethodDelete, recordPath(id), "", csrf, nil)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusNoContent && response.StatusCode != http.StatusNotFound {
				t.Errorf("Cloudflare fixture record cleanup returned HTTP %d", response.StatusCode)
			}
		}
	}()
	input := api.DNSRecordInput{
		Name: name, Type: "A", Ttl: 300, Comments: []api.RRsetComment{},
		Options: &map[string]api.RecordOptionValue{"proxied": {Boolean: new(false)}},
	}
	create := func(content string) api.DNSRecord {
		t.Helper()
		input.Content = content
		body := browser.request(http.MethodPost, zonePath+"/records", input, csrf, http.StatusCreated)
		record := decodeSQLiteResponse[api.DNSRecord](t, body)
		_, preexisting := previousIDs[record.Id]
		if record.Id == "" || preexisting || record.Name != name || record.Type != input.Type || record.Content != content {
			t.Fatal("Cloudflare did not return the newly created fixture record")
		}
		fixtureIDs[record.Id] = struct{}{}
		return record
	}
	first, second := create("192.0.2.10"), create("192.0.2.20")
	if first.Id == second.Id {
		t.Fatal("two Cloudflare records with the same name and type share an ID")
	}
	const viewerEmail = "cloudflare-viewer@example.test"
	viewerPassword := rand.Text()
	viewer := decodeSQLiteResponse[api.User](t, browser.request(http.MethodPost, "/api/v1/users", api.UserCreateRequest{
		DisplayName: "Cloudflare Fixture Viewer", Email: viewerEmail, IdentityProvider: "local", Password: &viewerPassword,
	}, csrf, http.StatusCreated))
	browser.request(http.MethodPost, environmentPath+"/grants", api.EnvironmentGrantCreateRequest{
		PrincipalKind: "user", PrincipalId: viewer.Id, Role: "viewer", Scope: "all_zones",
	}, csrf, http.StatusCreated)
	viewerBrowser := newSQLiteBrowser(t, origin)
	viewerBrowser.login(viewerEmail, viewerPassword)
	viewerBrowser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": rand.Text()}, viewerBrowser.session().CsrfToken, http.StatusNoContent)
	viewerBrowser.request(http.MethodGet, zonePath, nil, "", http.StatusOK)
	viewerBrowser.request(http.MethodDelete, recordPath(first.Id), nil, viewerBrowser.session().CsrfToken, http.StatusForbidden)

	events := decodeSQLiteResponse[api.AuditPage](t,
		browser.request(http.MethodGet, environmentPath+"/audit-events?action=record.create", nil, "", http.StatusOK))
	if len(events.Items) != 2 {
		t.Fatal("the application did not audit both record creates")
	}
	seen := make(map[string]bool, 2)
	for _, event := range events.Items {
		if event.ResourceId == nil || (*event.ResourceId != first.Id && *event.ResourceId != second.Id) || event.Status != "succeeded" {
			t.Fatal("an audit event lost the created record ID or success status")
		}
		seen[*event.ResourceId] = true
	}
	if len(seen) != 2 {
		t.Fatal("record creation audit IDs were duplicated")
	}

	input.Content = "192.0.2.30"
	updated := decodeSQLiteResponse[api.DNSRecord](t, browser.request(http.MethodPut, recordPath(second.Id), input, csrf, http.StatusOK))
	if updated.Id != second.Id || updated.Content != input.Content {
		t.Fatal("the Cloudflare update did not return the changed record")
	}
	assertRecords := func(want map[string]string) {
		t.Helper()
		current := readZone()
		if current.Records == nil {
			t.Fatal("zone detail omitted Cloudflare records")
		}
		for _, record := range *current.Records {
			if record.Name != name {
				continue
			}
			if content, exists := want[record.Id]; !exists || content != record.Content {
				t.Fatal("zone detail returned an unexpected fixture record")
			}
			delete(want, record.Id)
		}
		if len(want) != 0 {
			t.Fatal("zone detail omitted a fixture record")
		}
	}
	assertRecords(map[string]string{first.Id: first.Content, second.Id: updated.Content})
	browser.request(http.MethodDelete, recordPath(second.Id), nil, csrf, http.StatusNoContent)
	delete(fixtureIDs, second.Id)
	assertRecords(map[string]string{first.Id: first.Content})
}

func ensureCloudflareTestZone(t *testing.T, browser sqliteBrowser, zonesPath, name, csrf string) api.Zone {
	t.Helper()
	find := func() (api.Zone, bool) {
		path := zonesPath
		for {
			page := decodeSQLiteResponse[api.ZonePage](t, browser.request(http.MethodGet, path, nil, "", http.StatusOK))
			for _, zone := range page.Items {
				if !strings.EqualFold(strings.TrimSuffix(zone.Name, "."), name) {
					continue
				}
				if zone.Kind != "full" || zone.Id == "" {
					t.Fatal("the existing Cloudflare test zone must be a full zone")
				}
				return zone, true
			}
			if page.NextCursor == nil {
				break
			}
			next := zonesPath + "?cursor=" + url.QueryEscape(*page.NextCursor)
			if next == path {
				t.Fatal("zone inventory repeated its cursor")
			}
			path = next
		}
		return api.Zone{}, false
	}
	if zone, found := find(); found {
		return zone
	}
	payload, err := json.Marshal(api.ZoneCreateRequest{Name: name, Kind: "full"})
	if err != nil {
		t.Fatal("could not encode the fixture zone")
	}
	response := browser.do(http.MethodPost, zonesPath, "application/json", csrf, bytes.NewReader(payload))
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal("could not read the fixture zone response")
	}
	if response.StatusCode == http.StatusCreated {
		zone := decodeSQLiteResponse[api.Zone](t, body)
		if zone.Id == "" || zone.Kind != "full" || !strings.EqualFold(strings.TrimSuffix(zone.Name, "."), name) {
			t.Fatal("Cloudflare returned an unexpected new fixture zone")
		}
		return zone
	}
	// A concurrent seed may have created the same zone. Check by name before failing.
	if zone, found := find(); found {
		return zone
	}
	t.Fatalf("creating the Cloudflare test zone returned HTTP %d", response.StatusCode)
	return api.Zone{}
}
