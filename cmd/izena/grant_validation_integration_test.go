//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/connectortest"
)

func TestZoneGrantValidationConcurrentChanges(t *testing.T) {
	for _, test := range []struct {
		name           string
		separateTarget bool
		revokeActor    bool
		want           int
	}{
		{name: "delete via alias", want: http.StatusConflict},
		{name: "delete at another target", separateTarget: true, want: http.StatusCreated},
		{name: "revoke actor", revokeActor: true, want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			testZoneGrantValidationConcurrentChange(t, test.separateTarget, test.revokeActor, test.want)
		})
	}
}

func testZoneGrantValidationConcurrentChange(t *testing.T, separateTarget, revokeActor bool, want int) {
	t.Helper()
	const zoneID = "validated.example."
	started, resume := make(chan struct{}), make(chan struct{})
	releaseCheck := sync.OnceFunc(func() { close(resume) })
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var result any
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/probe":
			result = connector.Profile{DaemonType: "Fixture DNS"}
		case r.Method == http.MethodGet && r.URL.Path == "/check_zone_exists/"+zoneID:
			close(started)
			select {
			case <-resume:
				// The provider had found the zone before the deletion arrived.
			case <-r.Context().Done():
				return
			}
		case r.Method == http.MethodGet && r.URL.Path == "/get_zone_metadata/"+zoneID:
			result = connector.ZoneMetadata{ID: zoneID, Name: zoneID, Kind: "hosted", DeleteZone: true}
		case r.Method == http.MethodDelete && r.URL.Path == "/delete_zone/"+zoneID:
		default:
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		response := abi.Result{}
		if result != nil {
			var err error
			response.Value, err = abi.Marshal(result)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(response)
	})
	upstream := httptest.NewServer(upstreamHandler)
	defer upstream.Close()
	defer releaseCheck()

	provider := connectorhost.NewProvider(connectortest.Wasm(t), connectorhost.HTTPOptions{})
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(t.Context())) })
	app := newEnvironmentHTTPFixture(t, provider)
	expect := func(response *httptest.ResponseRecorder, status int) []byte {
		t.Helper()
		if response.Code != status {
			t.Fatalf("status = %d, want %d: %s", response.Code, status, response.Body.String())
		}
		return response.Body.Bytes()
	}

	environmentBody := fmt.Sprintf(`{"name":%q}`, t.Name())
	environment := decodeSQLiteResponse[api.Environment](t, expect(app.do(http.MethodPost, "/api/v1/environments", environmentBody), http.StatusCreated))
	environmentPath := "/api/v1/environments/" + environment.Id.String()
	grantPath := environmentPath + "/grants"
	register := func(name, endpoint string) api.Server {
		t.Helper()
		body := fmt.Sprintf(`{"name":%q,"connection":{"provider":"fixture","settings":{"endpoint":%q}}}`, name, endpoint)
		return decodeSQLiteResponse[api.Server](t, expect(app.do(http.MethodPost, environmentPath+"/servers", body), http.StatusCreated))
	}
	grantConnection := register("Grant connection", upstream.URL)
	grantBody := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":%q}]}`, app.member.ID, grantConnection.Id, zoneID)
	member := authz.User(app.member.ID)
	actor := app.adminPrincipal
	var mutate func() *httptest.ResponseRecorder
	if revokeActor {
		actor = member
		body := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"admin","scope":"all_zones"}`, member.ID)
		expect(app.do(http.MethodPost, grantPath, body), http.StatusCreated)
		mutate = func() *httptest.ResponseRecorder {
			return app.do(http.MethodDelete, grantPath+"/user/"+member.ID.String()+"/admin", "")
		}
	} else {
		deleteEndpoint := upstream.URL
		if separateTarget {
			other := httptest.NewServer(upstreamHandler)
			defer other.Close()
			deleteEndpoint = other.URL
		}
		deleteConnection := register("Delete connection", deleteEndpoint)
		mutate = func() *httptest.ResponseRecorder {
			return app.do(http.MethodDelete, environmentPath+"/servers/"+deleteConnection.Id.String()+"/zones/"+zoneID, "")
		}
	}

	grantDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { grantDone <- app.doAs(actor, http.MethodPost, grantPath, grantBody) }()
	select {
	case <-started:
	case response := <-grantDone:
		t.Fatalf("grant completed before validation: status = %d; %s", response.Code, response.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("grant validation did not reach the connector")
	}
	mutationDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { mutationDone <- mutate() }()
	select {
	case response := <-mutationDone:
		expect(response, http.StatusNoContent)
	case <-time.After(5 * time.Second):
		t.Fatal("another mutation waited for the blocked grant validation")
	}
	releaseCheck()
	select {
	case response := <-grantDone:
		if body := expect(response, want); want == http.StatusConflict && !strings.Contains(string(body), "zone_targets_changed") {
			t.Fatalf("grant conflict = %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("grant validation did not finish")
	}

	grants, err := app.authorization.ReadEnvironmentGrants(t.Context(), environment.Id, member)
	wantGrants := 0
	if want == http.StatusCreated {
		wantGrants = 1
	}
	if err != nil || len(grants) != wantGrants {
		t.Fatalf("grants = %v, %v; want %d", grants, err, wantGrants)
	}
}
