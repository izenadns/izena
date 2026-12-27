package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/dns"
)

func TestNotifyHandlerMapsAuthorizationFailureBeforeProviderCall(t *testing.T) {
	writer, err := audit.NewWriter(&auditHTTPStore{})
	if err != nil {
		t.Fatal(err)
	}
	provider := actionHandlerServerProvider{err: authz.ErrForbidden}
	service, err := dns.NewService(provider, dns.Options{Dispatches: testDispatches{}, Audit: writer, ZoneGrantCleaner: actionHandlerServerProvider{}})
	if err != nil {
		t.Fatalf("dns.NewService() error = %v", err)
	}
	ctx := withRequestPrincipal(context.Background(), authz.User(uuid.New()))
	handler := apiHandler{resourceHandlers: resourceHandlers{Zones: service}}
	_, err = handler.NotifyZone(ctx, api.NotifyZoneRequestObject{Params: api.NotifyZoneParams{IzenaExpectedVersion: testZoneContext}, EnvironmentId: api.EnvironmentId(uuid.New()), ServerId: api.ServerId(uuid.New()), ZoneId: api.ZoneId("example.org.")})
	body := handlerProblem(t, err)
	if body.Status != 403 || body.Code != "forbidden" {
		t.Fatalf("problem = %+v", body)
	}

}
