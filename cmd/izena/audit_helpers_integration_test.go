//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type auditFinalizeFailureStore struct{ *db.Pool }

func (auditFinalizeFailureStore) FinalizeAuditEvent(context.Context, uuid.UUID, db.AuditEventFinalization) (db.AuditEventRecord, error) {
	return db.AuditEventRecord{}, db.ErrQuery
}

// Simulate a denial after the database write, before the audit completes.
type deniedRename struct{ *db.Pool }

func (p deniedRename) UpdateGroup(ctx context.Context, record db.GroupRecord) (db.GroupRecord, error) {
	if _, err := p.Pool.UpdateGroup(ctx, record); err != nil {
		return db.GroupRecord{}, err
	}
	return db.GroupRecord{}, authz.ErrForbidden
}

func (fixture *identityHTTPFixture) assertAuditOutcomes(t *testing.T, path string, action audit.Action, want map[string]api.AuditEventStatus) {
	t.Helper()
	actor := fixture.adminPrincipal.ID
	response := fixture.do(http.MethodGet, path+"?actor_kind=user&actor="+actor.String()+"&action="+string(action), "")
	if response.Code != http.StatusOK {
		t.Fatalf("list %s audit events: HTTP %d", action, response.Code)
	}
	page := decodeResponse[api.AuditPage](t, response.Body.Bytes())
	for _, event := range page.Items {
		status, ok := want[event.RequestId]
		if !ok || event.RequestId == "" || event.Action != string(action) || event.ActorId == nil || *event.ActorId != actor || event.Status != status {
			t.Fatalf("unexpected %s audit result for request %q: action=%q actor=%v status=%q, want %q", action, event.RequestId, event.Action, event.ActorId, event.Status, status)
		}
		delete(want, event.RequestId)
	}
	if len(want) != 0 {
		t.Fatalf("missing %s audit outcomes by request ID: %v", action, want)
	}
}

func assertRenameSnapshot(t *testing.T, auditDB *sql.DB, actor uuid.UUID, requestID string, wantAction audit.Action, key, wantName string, wantStatus audit.Status) {
	t.Helper()
	var count int
	var actorID uuid.UUID
	var action, status string
	var raw []byte
	var complete bool
	err := auditDB.QueryRowContext(t.Context(), `select count(*) over (), actor_id, action, status, details, completed_at is not null
		from audit_events where request_id = $1`, requestID).Scan(&count, &actorID, &action, &status, &raw, &complete)
	if err != nil {
		t.Fatal(err)
	}
	if requestID == "" || count != 1 || actorID != actor || action != string(wantAction) || !complete || status != string(wantStatus) {
		t.Fatalf("rename audit = %d rows, actor %s, action %q, status %q, complete %v", count, actorID, action, status, complete)
	}
	var details audit.Details
	if err := json.Unmarshal(raw, &details); err != nil || details[key] != wantName {
		t.Fatalf("rename snapshot %s = %q, want %q, error %v", key, details[key], wantName, err)
	}
}
