//go:build integration

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

// Pause an affirmative provider answer while the caller's authority or the target changes.
type grantZone struct {
	stubDNS
	checked, resume chan struct{}
}

func (z *grantZone) Connect(connector.ConnectionConfig) (connector.Client, error) {
	return z, nil
}

func (z *grantZone) CheckZoneExists(ctx context.Context, id string) error {
	if id != "example.test." {
		return connector.ErrNotFound
	}
	close(z.checked)
	select {
	case <-z.resume:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (*grantZone) GetZoneMetadata(_ context.Context, id string) (connector.ZoneMetadata, error) {
	return connector.ZoneMetadata{ID: id, Name: id, Kind: "Native", DeleteZone: true}, nil
}

func (*grantZone) DeleteZone(context.Context, string) error { return nil }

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
	const zoneID = "example.test."
	provider := &grantZone{checked: make(chan struct{}), resume: make(chan struct{})}
	releaseCheck := sync.OnceFunc(func() { close(provider.resume) })
	defer releaseCheck()
	app := newDNSHTTPFixture(t, provider)
	record, base := dispatchTarget(t, app, provider)
	grantPath := "/api/v1/environments/" + record.EnvironmentID.String() + "/grants"
	grantBody := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_items","targets":[{"parent":{"kind":"dns.server","id":%q},"item_id":%q}]}`, app.member.ID, record.ID, zoneID)
	member := authz.User(app.member.ID)
	t.Cleanup(func() { _ = app.authorization.DeletePrincipalGrants(app.ctx, member) })
	actor := app.adminPrincipal
	var mutate func() *httptest.ResponseRecorder
	if revokeActor {
		actor = member
		if err := app.authorization.ChangeEnvironmentGrant(app.ctx, member, "", authz.RelationAdmin, record.EnvironmentID, nil, nil); err != nil {
			t.Fatal(err)
		}
		mutate = func() *httptest.ResponseRecorder {
			return app.do(http.MethodDelete, grantPath+"/user/"+member.ID.String()+"/admin", "")
		}
	} else {
		target := record
		target.ID, target.Name = uuid.New(), "alias"
		if separateTarget {
			target.TargetKey = uuid.NewString()
		}
		if _, err := app.pool.CreateServer(app.ctx, target); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = app.pool.DeleteServer(app.ctx, target.EnvironmentID, target.ID) })
		path := strings.Replace(base, record.ID.String(), target.ID.String(), 1) + "/zones/" + zoneID
		version := dispatchCondition(t, app, target, zoneID)
		mutate = func() *httptest.ResponseRecorder {
			return app.do(http.MethodDelete, path, "", version)
		}
	}

	grantDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { grantDone <- app.doAs(actor, http.MethodPost, grantPath, grantBody) }()
	select {
	case <-provider.checked:
	case response := <-grantDone:
		t.Fatalf("grant completed before validation: status = %d; %s", response.Code, response.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("grant validation did not reach the connector")
	}
	mutationDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { mutationDone <- mutate() }()
	select {
	case response := <-mutationDone:
		apiResponse(t, response, http.StatusNoContent)
	case <-time.After(5 * time.Second):
		t.Fatal("another mutation waited for the blocked grant validation")
	}
	releaseCheck()
	select {
	case response := <-grantDone:
		if body := apiResponse(t, response, want); want == http.StatusConflict && !strings.Contains(string(body), "targets_changed") {
			t.Fatalf("grant conflict = %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("grant validation did not finish")
	}

	grants, err := app.authorization.ReadEnvironmentGrants(t.Context(), record.EnvironmentID, member)
	wantGrants := 0
	if want == http.StatusCreated {
		wantGrants = 1
	}
	if err != nil || len(grants) != wantGrants {
		t.Fatalf("grants = %v, %v; want %d", grants, err, wantGrants)
	}
}
