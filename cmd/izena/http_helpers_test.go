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

type readinessPingerFake struct{ err error }

func (f readinessPingerFake) Ping(context.Context) error { return f.err }

type readinessProbeFake struct {
	ready bool
	err   error
}

func (f readinessProbeFake) Ready(context.Context) (bool, error) { return f.ready, f.err }

func newSessionTestUsers(t *testing.T) *identity.UserService {
	t.Helper()
	users, err := identity.NewUserService(
		struct{ identity.Repository }{},
		struct{ identity.PasswordManager }{},
		struct{ identity.SystemAuthorizer }{},
		struct{ identity.UserRelationships }{},
		struct{ identity.UserCredentialRevoker }{},
		[]identity.Provider{{ID: "local", Kind: "local"}},
		securityTestLocker{},
	)
	if err != nil {
		t.Fatal(err)
	}
	return users
}

func (f actionHandlerServerProvider) ClientForMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID) (connector.ZoneMutator, error) {
	return nil, f.err
}

type httpBearerTokens struct {
	token db.APITokenRecord
}

func (r *httpBearerTokens) ActiveAPIToken(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	if r.token.ID != id || r.token.DisabledAt != nil {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return r.token, nil
}

func (p actionHandlerServerProvider) Authorize(context.Context, authz.Principal, authz.Permission, authz.Resource) error {
	return p.err
}

func (p actionHandlerServerProvider) GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error) {
	return connector.DNSSEC{}, p.err
}

func (p actionHandlerServerProvider) ClientForZoneMutation(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, _ string) (connector.ZoneMutator, error) {
	return p.ClientForMutation(ctx, actor, environmentID, serverID)
}

func (p actionHandlerServerProvider) ClientForZoneAdministration(ctx context.Context, actor authz.Principal, environmentID, serverID uuid.UUID, _ string) (connector.ZoneMutator, error) {
	return p.ClientForMutation(ctx, actor, environmentID, serverID)
}

func (p actionHandlerServerProvider) GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error) {
	return server.Zone{}, p.err
}

func (p actionHandlerServerProvider) ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error) {
	return server.ZonePage{}, p.err
}

func (p actionHandlerServerProvider) Lock(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (p actionHandlerServerProvider) ZoneRegistrations(_ context.Context, environmentID, serverID uuid.UUID) ([]authz.ServerRegistration, error) {
	return []authz.ServerRegistration{{EnvironmentID: environmentID.String(), ServerID: serverID.String()}}, nil
}

func (p actionHandlerServerProvider) DeleteZoneGrants(context.Context, string, ...authz.ServerRegistration) error {
	return nil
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

func (p actionHandlerServerProvider) GetZoneMetadata(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error) {
	return server.Zone{}, p.err
}

func (actionHandlerServerProvider) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}
