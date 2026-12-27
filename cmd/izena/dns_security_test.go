package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/config"
)

func TestOpenAPIAcceptsEncodedProviderZoneIdentifier(t *testing.T) {
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{})
	path := "/api/v1/environments/" + uuid.NewString() + "/servers/" + uuid.NewString() + "/zones/opaque%2Fzone%3Fone%23two"
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("encoded zone route status = %d, want 401", response.Code)
	}
}

func TestOpenAPIRejectsInvalidZoneSettings(t *testing.T) {
	environmentPath := "/api/v1/environments/" + uuid.NewString()
	zonePath := environmentPath + "/servers/" + uuid.NewString() + "/zones/example.test."
	version := http.Header{"Izena-Expected-Version": {testZoneContext}}
	assertInvalidRequests(t, []invalidRequest{
		{name: "missing zone kind", method: http.MethodPatch, path: zonePath, headers: version, body: `{}`},
		{name: "old flat zone setting", method: http.MethodPost, path: zonePath[:strings.LastIndex(zonePath, "/")], body: `{"name":"example.test","kind":"native","nameservers":["ns.example.test."]}`},
		{name: "null zone kind", method: http.MethodPatch, path: zonePath, headers: version, body: `{"kind":null}`},
		{name: "empty zone kind", method: http.MethodPatch, path: zonePath, headers: version, body: `{"kind":""}`},
	})
}

func TestRequestLogScopeUsesMatchedDNSParameters(t *testing.T) {
	const environmentID = "11111111-1111-4111-8111-111111111111"
	const serverID = "22222222-2222-4222-8222-222222222222"
	assertRequestLogScope(t, []routeScopeCase{
		{"/api/v1/environments/" + environmentID + "/servers/" + serverID, environmentID, serverID},
		{"/api/v1/environments/not-an-id/servers/also-not-an-id", "", ""},
		{"/auth/unmatched/environments/" + environmentID + "/servers/" + serverID, "", ""},
	})
}
