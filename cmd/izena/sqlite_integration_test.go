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

	dbconn "github.com/izenadns/izena/internal/db/connection"
)

func TestSQLiteApplication(t *testing.T) {
	if location, err := dbconn.ParseURL(os.Getenv("IZENA_TEST_DATABASE_URL")); err != nil || location.Engine != dbconn.SQLite {
		t.Skip("requires SQLite")
	}
	const email = "sqlite-admin@example.test"
	directory := t.TempDir()
	bootstrapPassword, newPassword := rand.Text(), rand.Text()
	keyFile := writeSQLiteTestFile(t, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	passwordFile := writeSQLiteTestFile(t, bootstrapPassword)
	t.Setenv(config.EnvDevMode, "true")
	databaseURL := url.URL{Scheme: "file", Path: directory}
	t.Setenv(config.EnvDatabaseURL, databaseURL.String())
	t.Setenv(config.EnvEncryptionKeyFile, keyFile)
	t.Setenv(config.EnvBootstrapAdminEmail, email)
	t.Setenv(config.EnvBootstrapAdminDisplayName, "SQLite Admin")
	t.Setenv(config.EnvBootstrapAdminPasswordFile, passwordFile)
	t.Setenv(config.EnvBootstrapEnvironmentName, "Default")

	origin, stop := startSQLiteApplication(t, "127.0.0.1:0")
	browser := newSQLiteBrowser(t, origin)
	page := browser.request(http.MethodGet, "/auth/login?return_to=%2Fidentities", nil, "", http.StatusOK)
	for _, marker := range []string{`theme-navbar`, `href="/fonts.css"`, `href="/favicon.svg"`, `src="/static/browser-flow.js"`} {
		if !bytes.Contains(page, []byte(marker)) {
			t.Fatalf("Dex's initialization page is missing %s", marker)
		}
	}
	browser.login(email, bootstrapPassword)
	session := browser.session()
	activity := decodeSQLiteResponse[api.SessionLifetime](t, browser.request(http.MethodPost, "/api/v1/session/activity", nil, session.CsrfToken, http.StatusOK))
	if !activity.AbsoluteExpiresAt.Equal(session.AbsoluteExpiresAt) || !activity.IdleExpiresAt.After(session.IdleExpiresAt) {
		t.Fatal("browser activity did not extend only the native idle deadline")
	}
	browser.request(http.MethodPost, "/api/v1/users/me/password", map[string]string{"new_password": newPassword}, session.CsrfToken, http.StatusNoContent)
	session = browser.session()
	result := browser.request(http.MethodPost, "/api/v1/environments", map[string]string{"name": "SQLite environment"}, session.CsrfToken, http.StatusCreated)
	environment := decodeSQLiteResponse[api.Environment](t, result)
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
	startSQLiteApplication(t, browser.origin.Host)
	restarted := browser.session()
	if restarted.UserId != session.UserId {
		t.Fatal("browser session did not survive restart")
	}
	browser.client.Jar.SetCookies(browser.origin, []*http.Cookie{{Name: "izena_browser_flow", Path: "/", MaxAge: -1}})
	browser.request(http.MethodPost, "/auth/logout", nil, restarted.CsrfToken, http.StatusSeeOther)
	browser.request(http.MethodPost, "/auth/logout", nil, restarted.CsrfToken, http.StatusUnauthorized)
	browser.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusUnauthorized)
	browser.login(email, newPassword)
	grants := browser.request(http.MethodGet, environmentPath+"/grants", nil, "", http.StatusOK)
	if !bytes.Contains(grants, []byte(session.UserId.String())) {
		t.Fatal("environment ownership did not survive restart")
	}
}
