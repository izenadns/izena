//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/izenadns/izena-connector-interface/abi"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/connectortest"
)

func TestZoneInventoryThroughWasm(t *testing.T) {
	const cursor = "upstream+/cursor=="
	const unsupportedZoneID = "unsupported.example."
	signed := connector.ZoneMetadata{ID: "signed.example.", Name: "signed.example.", Kind: "hosted", DNSSEC: new(true)}
	unavailable := connector.ZoneMetadata{ID: "other.example.", Name: "other.example.", Kind: "hosted", DNSSECUnavailable: true}
	var listReads, continuationReads, metadataReads atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var result any
		switch r.URL.Path {
		case "/probe":
			result = connector.Profile{DaemonType: "Fixture DNS"}
		case "/list_zones_page":
			listReads.Add(1)
			switch r.URL.Query().Get("cursor") {
			case "":
				result = connector.Page[connector.ZoneMetadata]{Items: []connector.ZoneMetadata{signed}, NextCursor: cursor}
			case cursor:
				if continuationReads.Add(1) == 1 {
					_ = json.NewEncoder(w).Encode(abi.Result{Error: abi.EncodeFailure(connector.ErrUnavailable)})
					return
				}
				result = connector.Page[connector.ZoneMetadata]{Items: []connector.ZoneMetadata{unavailable}}
			default:
				t.Error("the host changed the connector's cursor")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		case "/get_zone_metadata/" + signed.ID:
			metadataReads.Add(1)
			result = signed
		case "/get_zone_metadata/" + unsupportedZoneID:
			_ = json.NewEncoder(w).Encode(abi.Result{Error: abi.EncodeFailure(connector.ErrUnsupported)})
			return
		default:
			t.Errorf("unexpected upstream request: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, err := abi.Marshal(result)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(abi.Result{Value: raw})
	}))
	defer upstream.Close()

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

	environment := decodeResponse[api.Environment](t, expect(app.do(http.MethodPost, "/api/v1/environments", `{"name":"Zone pagination"}`), http.StatusCreated))
	serversPath := "/api/v1/environments/" + environment.Id.String() + "/servers"
	zoneConnection := fmt.Sprintf(`{"name":"Zone pagination","connection":{"provider":"fixture","settings":{"endpoint":%q}}}`, upstream.URL)
	server := decodeResponse[api.Server](t, expect(app.do(http.MethodPost, serversPath, zoneConnection), http.StatusCreated))
	zonesPath := serversPath + "/" + server.Id.String() + "/zones"
	first := decodeResponse[api.ZonePage](t, expect(app.do(http.MethodGet, zonesPath+"?limit=1", ""), http.StatusOK))
	if len(first.Items) != 1 || first.Items[0].Id != signed.ID || first.Items[0].Dnssec == nil || !*first.Items[0].Dnssec || first.NextCursor == nil || listReads.Load() != 1 {
		t.Fatalf("first page = %+v, list requests = %d", first, listReads.Load())
	}
	nextPath := zonesPath + "?limit=1&cursor=" + url.QueryEscape(*first.NextCursor)
	expect(app.do(http.MethodGet, nextPath, ""), http.StatusBadGateway)
	last := decodeResponse[api.ZonePage](t, expect(app.do(http.MethodGet, nextPath, ""), http.StatusOK))
	if len(last.Items) != 1 || last.Items[0].Id != unavailable.ID || last.Items[0].DnssecUnavailable == nil || !*last.Items[0].DnssecUnavailable || last.NextCursor != nil {
		t.Fatalf("last page = %+v", last)
	}

	member := authz.User(app.member.ID)
	targets := []authz.ZoneTarget{
		{ServerID: server.Id, ZoneID: signed.ID},
		{ServerID: server.Id, ZoneID: unsupportedZoneID},
	}
	if err := app.authorization.ChangeEnvironmentGrant(app.ctx, member, "", authz.RelationViewer, environment.Id, nil, targets); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = app.authorization.ChangeEnvironmentGrant(app.ctx, member, authz.RelationViewer, "", environment.Id, targets, nil)
	})
	scoped := decodeResponse[api.ZonePage](t, expect(app.doAs(member, http.MethodGet, zonesPath, ""), http.StatusOK))
	if len(scoped.Items) != 1 || scoped.Items[0].Id != signed.ID || scoped.Items[0].Dnssec == nil || !*scoped.Items[0].Dnssec || scoped.NextCursor != nil {
		t.Fatalf("selected-zone inventory = %+v", scoped)
	}
	expect(app.doAs(member, http.MethodGet, zonesPath+"?cursor=malformed", ""), http.StatusBadRequest)
	conflict := decodeResponse[api.Problem](t, expect(app.doAs(member, http.MethodGet, nextPath, ""), http.StatusConflict))
	if conflict.Code != "zone_traversal_changed" {
		t.Fatal("cursor from a different scope did not require a restart")
	}
	metadata := decodeResponse[api.ZoneSummary](t, expect(app.doAs(member, http.MethodGet, zonesPath+"/"+signed.ID+"/metadata", ""), http.StatusOK))
	if metadata.Id != signed.ID || metadata.Name != signed.Name || string(metadata.Role) != string(authz.RelationViewer) || metadata.Dnssec == nil || !*metadata.Dnssec {
		t.Fatalf("authorized metadata = %+v", metadata)
	}
	expect(app.doAs(member, http.MethodGet, zonesPath+"/"+unavailable.ID+"/metadata", ""), http.StatusForbidden)
	if listReads.Load() != 3 || metadataReads.Load() != 2 {
		t.Fatalf("upstream inventory reads = %d, exact metadata reads = %d", listReads.Load(), metadataReads.Load())
	}
}
