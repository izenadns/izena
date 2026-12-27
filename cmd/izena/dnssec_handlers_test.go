package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func TestDNSSECResponseMapsPublicKeyMetadata(t *testing.T) {
	active := true
	published := true
	keyTag := int32(51288)
	algorithm := "ECDSAP256SHA256"
	bits := int32(256)
	input := dns.DNSSEC{
		Enabled: true,
		Active:  &active,
		Keys: []connector.DNSSECKey{{
			ID:        7,
			KeyType:   "ksk",
			Active:    active,
			Published: published,
			DNSKEY:    "257 3 13 AQID",
			KeyTag:    keyTag,
			Algorithm: &algorithm,
			Bits:      &bits,
			DS:        []string{"51288 13 2 ABCD"},
		}},
	}

	response := dnssecResponse(input)
	if response.Keys == nil || len(*response.Keys) != 1 {
		t.Fatalf("keys = %+v, want one key", response.Keys)
	}
	key := (*response.Keys)[0]
	if key.Id != 7 || key.KeyType != api.Ksk || key.KeyTag != 51288 || !key.Active || !key.Published || key.Dnskey != "257 3 13 AQID" {
		t.Fatalf("key = %+v, want mapped key metadata", key)
	}
	if key.Ds == nil || len(*key.Ds) != 1 || (*key.Ds)[0] != "51288 13 2 ABCD" {
		t.Fatalf("ds = %+v, want mapped DS records", key.Ds)
	}

	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	if strings.Contains(string(encoded), "privatekey") {
		t.Fatalf("response contains private key material: %s", encoded)
	}
}

func TestDNSSECResponsePreservesDSAvailability(t *testing.T) {
	for _, test := range []struct {
		name string
		ds   []string
		want string
	}{
		{name: "absent"},
		{name: "empty", ds: []string{}, want: "[]"},
		{name: "populated", ds: []string{"51288 13 2 ABCD"}, want: `["51288 13 2 ABCD"]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := dnssecResponse(dns.DNSSEC{Enabled: true, Keys: []connector.DNSSECKey{{ID: 7, KeyType: "zsk", Active: true, Published: true, DNSKEY: "256 3 13 AQID", KeyTag: 2063, DS: test.ds}}})
			encoded, err := json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				Keys []map[string]json.RawMessage `json:"keys"`
			}
			if err := json.Unmarshal(encoded, &body); err != nil {
				t.Fatal(err)
			}
			if got := string(body.Keys[0]["ds"]); got != test.want {
				t.Fatalf("DS JSON = %q, want %q", got, test.want)
			}
		})
	}
}

func TestUpdateDNSSECMapsMutationUncertaintyBeforeBackendClassification(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "not found after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneNotFound), wantStatus: 502},
		{name: "unsupported after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneUnsupported), wantStatus: 502},
		{name: "timeout after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneTimeout), wantStatus: 504},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := handlerProblem(t, updateDNSSECError(test.err))
			if body.Status != test.wantStatus {
				t.Fatalf("DNSSEC problem = %+v, want %d", body, test.wantStatus)
			}

		})
	}
}

func TestUpdateDNSSECRejectsMalformedZoneBeforeDependencyCalls(t *testing.T) {
	handler := apiHandler{resourceHandlers: resourceHandlers{Zones: &dns.Service{}}}
	ctx := withRequestPrincipal(t.Context(), authz.User(uuid.New()))
	for _, zoneID := range []string{"   ", "invalid\nzone"} {
		t.Run(zoneID, func(t *testing.T) {
			_, err := handler.UpdateDNSSEC(ctx, api.UpdateDNSSECRequestObject{
				EnvironmentId: uuid.New(), ServerId: uuid.New(), ZoneId: zoneID,
				Body: &api.UpdateDNSSECJSONRequestBody{Enabled: true},
			})
			problem := handlerProblem(t, err)
			if problem.Status != 400 || problem.Code != "invalid_dnssec" {
				t.Fatalf("DNSSEC problem = %+v; want invalid request without dependency calls", problem)
			}
		})
	}
}
