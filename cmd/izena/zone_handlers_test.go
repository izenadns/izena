package main

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/dns"
)

func TestZoneSummaryPreservesKnownAndUnknownSigningState(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		encoded, err := json.Marshal(zoneResponse(dns.Zone{Zone: connector.Zone{ID: "example.test.", Name: "example.test.", Kind: "native", DNSSEC: &enabled}}))
		if err != nil {
			t.Fatal(err)
		}
		var value map[string]any
		if err := json.Unmarshal(encoded, &value); err != nil {
			t.Fatal(err)
		}
		if value["dnssec"] != enabled {
			t.Fatalf("zone summary signing state = %v, want %v", value["dnssec"], enabled)
		}
	}
	encoded, err := json.Marshal(zoneResponse(dns.Zone{Zone: connector.Zone{ID: "example.test.", Name: "example.test.", Kind: "native"}}))
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if value["dnssec"] != nil {
		t.Fatalf("unknown signing state became %v", value["dnssec"])
	}
}

func TestUpdateZoneMapsMutationUncertaintyBeforeBackendClassification(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "not found after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneNotFound), wantStatus: 502},
		{name: "validation after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneValidation), wantStatus: 502},
		{name: "unsupported after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneUnsupported), wantStatus: 502},
		{name: "timeout after mutation", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneTimeout), wantStatus: 504},
		{name: "not found", err: dns.ErrZoneNotFound, wantStatus: 404},
		{name: "validation", err: dns.ErrZoneValidation, wantStatus: 422},
		{name: "unsupported", err: dns.ErrZoneUnsupported, wantStatus: 422},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := handlerProblem(t, updateZoneError(test.err))
			if body.Status != test.wantStatus {
				t.Fatalf("update problem = %+v, want %d", body, test.wantStatus)
			}
			if errors.Is(test.err, dns.ErrZoneMutationUncertain) && body.Code != "dns_provider_outcome_unknown" {
				t.Fatalf("missing uncertain outcome: %s", body.Code)
			}
			if test.wantStatus == 502 && body.Detail != "The DNS provider could not confirm the zone update" {
				t.Fatalf("unexpected diagnostic: %s", body.Detail)
			}

		})
	}
}

func TestCreateZoneReportsUnconfirmedMutation(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		wantStatus int
		wantDetail string
	}{
		{
			name: "created zone with incomplete settings",
			err: errors.Join(dns.ErrZoneMutationUncertain, &connector.Error{
				Kind: connector.ErrUnavailable, Detail: "The zone was created. Open the zone to check its settings.",
			}),
			wantStatus: 502,
			wantDetail: "The zone was created. Open the zone to check its settings.",
		},
		{name: "unreadable creation response", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneMalformed), wantStatus: 502, wantDetail: "The DNS provider could not confirm the zone creation"},
		{name: "timeout", err: errors.Join(dns.ErrZoneMutationUncertain, dns.ErrZoneTimeout), wantStatus: 504, wantDetail: "The DNS provider timed out"},
		{name: "authentication rejection", err: dns.ErrZoneAuthentication, wantStatus: 502, wantDetail: "The DNS provider could not create the zone"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := handlerProblem(t, createZoneError(test.err))
			if body.Status != test.wantStatus || body.Detail != test.wantDetail {
				t.Fatalf("create problem = %+v, want %d / %q", body, test.wantStatus, test.wantDetail)
			}
		})
	}
}
