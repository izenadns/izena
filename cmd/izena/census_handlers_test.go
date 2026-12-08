package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
)

type fakeCensusService struct {
	summary census.EnvironmentSummary
	err     error
	actor   authz.Principal
	envID   uuid.UUID
}

func (f *fakeCensusService) Environment(_ context.Context, actor authz.Principal, id uuid.UUID) (census.EnvironmentSummary, error) {
	f.actor = actor
	f.envID = id
	return f.summary, f.err
}

func TestGetEnvironmentCensusHandler(t *testing.T) {
	sessions, user := newSecurityTestSessionWithPasswordGate(t, false)
	environmentID := uuid.New()
	serverID := uuid.New()
	collectedAt := time.Date(2026, time.December, 7, 19, 5, 0, 0, time.UTC)
	zonesTotal, recordsTotal := int64(5), int64(24)

	service := &fakeCensusService{
		summary: census.EnvironmentSummary{
			CollectedAt: &collectedAt,
			Servers: []census.ServerSummary{
				{
					ID:          serverID,
					Name:        "Bilbo primary",
					Provider:    "powerdns-authoritative",
					TestStatus:  "passed",
					TestCode:    "ok",
					ZonesRead:   true,
					ZoneCount:   &zonesTotal,
					RecordCount: &recordsTotal,
					RecordModel: "rrsets",
				},
			},
			Zones: census.ZoneSummary{
				Complete:   true,
				DNSSEC:     census.DNSSECSummary{Signed: 4, Unsigned: 1},
				ByProvider: []census.BucketCount{{Key: "powerdns-authoritative", Count: 5}},
				ByKind:     []census.BucketCount{{Key: "native", Count: 5}},
			},
			Records: census.RecordSummary{
				Complete: true,
				Models:   []string{"rrsets"},
				ByType:   []census.TypeCount{{Type: "A", Count: 18}, {Type: "TXT", Count: 6}},
			},
			AuditActivity: []census.AuditDaySummary{
				{Day: time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC), Succeeded: 3, Failed: 1, Total: 4},
			},
			AuditByResource: []census.BucketCount{
				{Key: "records", Count: 3},
				{Key: "zones", Count: 1},
			},
		},
	}

	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions, Census: service})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments/"+environmentID.String()+"/census", nil)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", response.Code, response.Body.String())
	}
	if service.envID != environmentID || service.actor.ID != user.ID {
		t.Fatalf("captured request = (%s, %+v)", service.envID, service.actor)
	}
	var payload map[string]any
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	serversPayload, _ := payload["servers"].([]any)
	firstServer, _ := serversPayload[0].(map[string]any)
	if firstServer["record_model"] != "rrsets" {
		t.Fatalf("record_model = %v, want rrsets", firstServer["record_model"])
	}
	zonesPayload, _ := payload["zones"].(map[string]any)
	byProviderPayload, _ := zonesPayload["by_provider"].([]any)
	if len(byProviderPayload) != 1 {
		t.Fatalf("zones.by_provider = %v, want 1 entry", zonesPayload["by_provider"])
	}
	auditByResource, _ := payload["audit_by_resource"].([]any)
	if len(auditByResource) != 2 {
		t.Fatalf("audit_by_resource = %v, want 2 entries", payload["audit_by_resource"])
	}

	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "forbidden", err: authz.ErrForbidden, status: http.StatusForbidden, code: "forbidden"},
		{name: "not found", err: authz.ErrNotFound, status: http.StatusNotFound, code: "environment_not_found"},
		{name: "unavailable", err: census.ErrUnavailable, status: http.StatusServiceUnavailable, code: "census_service_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			service.err = test.err
			recorder := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments/"+environmentID.String()+"/census", nil)
			req.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			server.Handler.ServeHTTP(recorder, req)
			assertProblem(t, recorder, test.status, test.code)
		})
	}

	t.Run("nil census service returns 503", func(t *testing.T) {
		unconfigured := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions})
		recorder := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments/"+environmentID.String()+"/census", nil)
		req.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
		unconfigured.Handler.ServeHTTP(recorder, req)
		assertProblem(t, recorder, http.StatusServiceUnavailable, "census_service_unavailable")
	})

	t.Run("sanitizes unexpected enum values and bounds test_code", func(t *testing.T) {
		mapped := environmentCensusResponse(census.EnvironmentSummary{
			Servers: []census.ServerSummary{{
				ID:          serverID,
				Name:        "Edge",
				Provider:    "custom",
				TestStatus:  "bogus",
				TestCode:    strings.Repeat("x", 125),
				RecordModel: "unexpected",
			}},
			Records: census.RecordSummary{Models: []string{"rrsets", "unexpected", "records"}},
		})
		if mapped.Servers[0].TestStatus != "unknown" || mapped.Servers[0].RecordModel != nil {
			t.Fatalf("unexpected server mapping: %+v", mapped.Servers[0])
		}
		if mapped.Servers[0].TestCode == nil || len([]rune(*mapped.Servers[0].TestCode)) != 100 {
			t.Fatalf("unexpected test_code length: %v", mapped.Servers[0].TestCode)
		}
		if len(mapped.Records.Models) != 2 || mapped.Records.Models[0] != "rrsets" || mapped.Records.Models[1] != "records" {
			t.Fatalf("unexpected models: %+v", mapped.Records.Models)
		}
	})
}
