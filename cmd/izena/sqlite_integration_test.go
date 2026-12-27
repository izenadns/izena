//go:build integration

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/db"
	dbconn "github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/secrets"
)

func TestSQLiteApplication(t *testing.T) {
	if _, engine := db.TestDatabase(t); engine != dbconn.SQLite {
		t.Skip("requires SQLite")
	}
	const email = "sqlite-admin@example.test"
	directory := t.TempDir()
	bootstrapPassword, newPassword := rand.Text(), rand.Text()
	key := make([]byte, secrets.MasterKeySize)
	rand.Read(key)
	keyFile := writeTestFile(t, base64.StdEncoding.EncodeToString(key))
	passwordFile := writeTestFile(t, bootstrapPassword)
	t.Setenv(config.EnvDevMode, "true")
	databaseURL := url.URL{Scheme: "file", Path: directory}
	t.Setenv(config.EnvDatabaseURL, databaseURL.String())
	t.Setenv(config.EnvEncryptionKeyFile, keyFile)
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "SQLite Admin")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, passwordFile)
	t.Setenv(config.EnvBootstrapEnvironmentName, "Default")

	noConnectors := func(connectorhost.HTTPOptions) ([]*connectorhost.Provider, error) { return nil, nil }
	origin, stop := startTestApplication(t, "127.0.0.1:0", "", dnsResources(noConnectors))
	browser := newIntegrationBrowser(t, origin)
	browser.login(email, bootstrapPassword)
	session := browser.session()
	activity := decodeResponse[api.SessionLifetime](t, browser.request(http.MethodPost, "/api/v1/session/activity", nil, session.CsrfToken, http.StatusOK))
	if !activity.AbsoluteExpiresAt.Equal(session.AbsoluteExpiresAt) || !activity.IdleExpiresAt.After(session.IdleExpiresAt) {
		t.Fatal("browser activity did not extend only the native idle deadline")
	}
	browser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": newPassword}, session.CsrfToken, http.StatusNoContent)
	session = browser.session()
	result := browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "SQLite environment"}, session.CsrfToken, http.StatusCreated)
	environment := decodeResponse[api.Environment](t, result)
	environmentPath := "/api/v1/environments/" + environment.Id.String()
	audit := browser.request(http.MethodGet, "/api/v1/audit-events?action=environment.create", nil, "", http.StatusOK)
	if !bytes.Contains(audit, []byte(environment.Id.String())) {
		t.Fatal("environment creation was not audited")
	}
	stop()

	for _, name := range []string{dbconn.ApplicationFile, dbconn.DexFile, dbconn.OpenFGAFile} {
		info, err := os.Stat(filepath.Join(directory, name))
		if err != nil || info.Size() == 0 {
			t.Fatalf("database file %s was not persisted: %v", name, err)
		}
	}
	t.Run("installation work key", func(t *testing.T) {
		testInstallationWorkKey(t, databaseURL.String(), key)
	})
	startTestApplication(t, browser.origin.Host, "", dnsResources(noConnectors))
	restarted := browser.session()
	if restarted.UserId != session.UserId {
		t.Fatal("browser session did not survive restart")
	}
	browser.request(http.MethodPost, "/auth/logout", nil, restarted.CsrfToken, http.StatusSeeOther)
	browser.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusUnauthorized)
	browser.login(email, newPassword)
	grants := browser.request(http.MethodGet, environmentPath+"/grants", nil, "", http.StatusOK)
	if !bytes.Contains(grants, []byte(session.UserId.String())) {
		t.Fatal("environment ownership did not survive restart")
	}
}
