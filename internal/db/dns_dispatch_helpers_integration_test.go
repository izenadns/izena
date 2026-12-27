//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func startDNSEvent(t *testing.T, p *db.Pool, server db.ServerRecord, action string) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	id := uuid.New()
	t.Cleanup(func() {
		ctx := context.WithoutCancel(ctx)
		_, _ = p.Exec(ctx, "DELETE FROM dns_dispatch_targets WHERE id = ?", id)
		_, _ = p.Exec(ctx, "DELETE FROM audit_events WHERE id = ?", id)
	})
	var zone *string
	if action != "zone.create" {
		zone = new("example.test.")
	}
	_, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{ID: id, ItemID: zone, Parent: new(db.ServerParent(server.ID)), EnvironmentID: &server.EnvironmentID,
		ActorKind: "system", Action: action, ResourceType: "zone", RequestID: uuid.NewString(), Status: "started", Details: []byte("{}"), CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func withDispatch(t *testing.T, p *db.Pool, server db.ServerRecord, id uuid.UUID, effect db.DispatchEffect, key string, send func(context.Context, db.DNSDispatch) error) {
	t.Helper()
	if err := tryDispatch(t, p, server, id, effect, key, send); err != nil {
		t.Fatal(err)
	}
}

func tryDispatch(t *testing.T, p *db.Pool, server db.ServerRecord, id uuid.UUID, effect db.DispatchEffect, key string, send func(context.Context, db.DNSDispatch) error) error {
	t.Helper()
	d := db.DNSDispatch{ID: id, ServerID: server.ID, Effect: effect, ZoneKey: key}
	if effect == db.CreateDispatch {
		d.Apex, d.ZoneKey = key, ""
	}
	if len(server.Members) > 0 {
		d.EndpointID, d.RouteRevision = server.Members[0].ID, server.Members[0].RouteRevision
	}
	if effect == db.DeleteDispatch || effect == db.CreateDispatch {
		key = ""
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	return p.LockDNS(ctx, server.ID, key, func(ctx context.Context) error {
		if err := p.BeginDNSDispatch(ctx, &d); err != nil {
			return err
		}
		return send(ctx, d)
	})
}
