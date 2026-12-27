//go:build integration

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db/connection"
)

func TestStartupWithInvalidSavedEndpoint(t *testing.T) {
	const email = "connector-startup@example.test"
	password := rand.Text()
	databaseURL := url.URL{Scheme: "file", Path: t.TempDir()}
	t.Setenv(config.EnvDevMode, "true")
	t.Setenv(config.EnvDatabaseURL, databaseURL.String())
	t.Setenv(config.EnvEncryptionKeyFile, writeTestFile(t, base64.StdEncoding.EncodeToString(make([]byte, 32))))
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "Connector startup")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, writeTestFile(t, password))
	t.Setenv(config.EnvBootstrapEnvironmentName, "Default")

	upstream := newConnectorFixture(t)
	origin, stop := startTestApplication(t, "127.0.0.1:0", "", dnsResources(fixtureConnectors(t)))
	browser := newIntegrationBrowser(t, origin)
	browser.login(email, password)
	csrf := browser.session().CsrfToken
	browser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": rand.Text()}, csrf, http.StatusNoContent)
	csrf = browser.session().CsrfToken
	environment := decodeResponse[api.Environment](t, browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "Saved connections"}, csrf, http.StatusCreated))
	path := "/api/v1/environments/" + environment.Id.String()
	create := func(name string) api.Server {
		t.Helper()
		return decodeResponse[api.Server](t, browser.request(http.MethodPost, path+"/servers", api.ServerCreateRequest{
			Name: name,
			Connection: api.ServerConnectionConfiguration{
				Provider: "fixture",
				Settings: &map[string]string{"endpoint": upstream.url},
				Secrets:  &map[string]string{"token": rand.Text()},
			},
		}, csrf, http.StatusCreated))
	}
	good, invalid := create("Healthy"), create("Invalid endpoint")
	stop()

	database, err := connection.Open(t.Context(), databaseURL.Path, connection.ApplicationFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	const invalidURL = "http://bad.example?untrusted"
	seedConnectorBinding(t, database, invalid.Id, invalidURL, invalidURL)
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	startTestApplication(t, browser.origin.Host, "", dnsResources(fixtureConnectors(t)))
	invalidPath := path + "/servers/" + invalid.Id.String()
	saved := decodeResponse[api.Server](t, browser.request(http.MethodGet, invalidPath, nil, "", http.StatusOK))
	if saved.LastTestStatus == nil || *saved.LastTestStatus != "failed" ||
		saved.LastTestCode == nil || *saved.LastTestCode != "invalid_server" || !saved.CredentialConfigured {
		t.Fatal("invalid saved registration did not retain its credentials and report invalid configuration")
	}
	browser.request(http.MethodGet, invalidPath+"/zones", nil, "", http.StatusServiceUnavailable)
	browser.request(http.MethodGet, path+"/servers/"+good.Id.String()+"/zones", nil, "", http.StatusOK)
	session := browser.session()
	grant := json.RawMessage(fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_items","targets":[{"parent":{"kind":"dns.server","id":%q},"item_id":"zone-1"}]}`, session.UserId, invalid.Id))
	browser.request(http.MethodPost, path+"/grants", grant, session.CsrfToken, http.StatusBadRequest)
	browser.request(http.MethodDelete, invalidPath, nil, session.CsrfToken, http.StatusNoContent)

	upstream.close()
	probe := decodeResponse[api.ServerTestResult](t, browser.request(http.MethodPost, path+"/servers/"+good.Id.String()+"/test", nil, session.CsrfToken, http.StatusOK))
	if probe.Status != api.ServerTestResultStatusFailed {
		t.Fatal("unreachable endpoint passed its connection test")
	}
	browser.request(http.MethodGet, "/health/ready", nil, "", http.StatusOK)
}
