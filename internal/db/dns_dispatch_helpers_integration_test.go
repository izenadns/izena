//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func startDNSAudit(t *testing.T, p *db.Pool, server db.ServerRecord, action string) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	id := uuid.New()
	t.Cleanup(func() {
		ctx := context.WithoutCancel(ctx)
		_, _ = p.Exec(ctx, "DELETE FROM dns_dispatch_targets WHERE id = ?", id)
		_, _ = p.Exec(ctx, "DELETE FROM audit_events WHERE id = ?", id)
	})
	zone := "example.test."
	_, err := p.CreateAuditEvent(ctx, db.AuditEventRecord{ID: id, ZoneID: &zone, ServerID: &server.ID, EnvironmentID: &server.EnvironmentID,
		ActorKind: "system", Action: action, ResourceType: "zone", RequestID: uuid.NewString(), Status: "started", Details: []byte("{}"), CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func withDNSMutation(t *testing.T, p *db.Pool, server db.ServerRecord, id uuid.UUID, kind db.DispatchKind, send func(context.Context) error) {
	t.Helper()
	withScopedDNSMutation(t, p, server, id, kind, "", send)
}

func withScopedDNSMutation(t *testing.T, p *db.Pool, server db.ServerRecord, id uuid.UUID, kind db.DispatchKind, key string, send func(context.Context) error) {
	t.Helper()
	var err error
	run := func(ctx context.Context) error {
		if err := p.BeginDNSDispatch(ctx, id, server.ID, kind, key); err != nil {
			return err
		}
		return send(ctx)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	err = p.LockDNS(ctx, server.ID, kind == db.DeleteDispatch, run)
	if err != nil {
		t.Fatal(err)
	}
}
