package main

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"

	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

type actionHandlerServerProvider struct {
	err     error
	mutator connector.ZoneMutator
}

func (p actionHandlerServerProvider) WithZoneWrite(ctx context.Context, _ authz.Principal, env, id uuid.UUID, zone string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	if p.err != nil {
		return p.err
	}
	return run(ctx, server.WriteTarget{Record: db.ServerRecord{ID: id, EnvironmentID: env}, ZoneKey: zone, Binding: testZoneContext,
		Client: func(db.ServerEndpoint) (connector.ZoneMutator, error) { return p.mutator, nil },
	})
}
func (actionHandlerServerProvider) MarkTransportLoss(context.Context, db.ServerRecord, uuid.UUID) error {
	return nil
}
func (actionHandlerServerProvider) InvalidateZoneReads(context.Context, uuid.UUID, string) {}

func (actionHandlerServerProvider) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}

func (p actionHandlerServerProvider) GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error) {
	return connector.DNSSEC{}, p.err
}

func (p actionHandlerServerProvider) GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string, bool) (server.Zone, error) {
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
