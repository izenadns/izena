package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/server"
)

type actionHandlerServerProvider struct{ err error }

type deadlineBearer struct {
	authenticate func(*http.Request) (authz.Principal, error)
}

func (b deadlineBearer) AuthenticateRequest(request *http.Request) (context.Context, authz.Principal, error) {
	principal, err := b.authenticate(request)
	return request.Context(), principal, err
}

func newSessionTestUsers(t *testing.T, locker locking.Locker) *identity.UserService {
	t.Helper()
	users, err := identity.NewUserService(
		struct{ identity.Repository }{},
		struct{ identity.PasswordManager }{},
		struct{ identity.SystemAuthorizer }{},
		struct{ identity.UserRelationships }{},
		struct{ identity.UserCredentialRevoker }{},
		[]identity.Provider{{ID: "local", Kind: "local"}},
		locker,
	)
	if err != nil {
		t.Fatal(err)
	}
	return users
}

func (p actionHandlerServerProvider) PrepareZoneLifecycle(context.Context, authz.Principal, uuid.UUID, uuid.UUID) (func(bool) (server.ZoneLifecycle, error), error) {
	return func(bool) (server.ZoneLifecycle, error) { return server.ZoneLifecycle{}, p.err }, nil
}

type httpBearerTokens struct {
	token db.APITokenRecord
}

func (r *httpBearerTokens) ActiveAPIToken(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
	if r.token.ID != id || r.token.DisabledAt != nil {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return r.token, nil
}

func (actionHandlerServerProvider) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}

func (p actionHandlerServerProvider) GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error) {
	return connector.DNSSEC{}, p.err
}

func (p actionHandlerServerProvider) ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error) {
	return nil, p.err
}

func (p actionHandlerServerProvider) ClientForZoneAdministration(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error) {
	return nil, p.err
}

func (p actionHandlerServerProvider) GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error) {
	return server.Zone{}, p.err
}

func (p actionHandlerServerProvider) GetZoneMetadata(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error) {
	return server.Zone{}, p.err
}

func (p actionHandlerServerProvider) ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error) {
	return server.ZonePage{}, p.err
}

func (p actionHandlerServerProvider) Lock(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (p actionHandlerServerProvider) DeleteResourceGrants(context.Context, ...authz.Resource) (bool, error) {
	return false, nil
}

// Exercise the error writer used by the strict HTTP handler, including its public body.
func handlerProblem(t *testing.T, err error) api.Problem {
	t.Helper()
	if err == nil {
		t.Fatal("expected a handler failure")
	}
	recorder := httptest.NewRecorder()
	httpserver.WriteError(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/example", nil), err)
	var body api.Problem
	if decodeErr := json.Unmarshal(recorder.Body.Bytes(), &body); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if body.Status != recorder.Code || body.RequestId == "" {
		t.Fatalf("invalid problem response: %+v", body)
	}
	return body
}
