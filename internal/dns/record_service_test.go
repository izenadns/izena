package dns

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

func TestUpdateRecordUsesAuthorizedZoneAndAuditsOpaqueID(t *testing.T) {
	const zoneID, recordID = "zone%2Fid", "record%2Fid"
	actor, environmentID, serverID := authz.User(uuid.New()), uuid.New(), uuid.New()
	input := connector.IndividualRecordInput{Name: "www.example.test.", Type: "a", TTL: 300, Content: "192.0.2.2"}
	mutator := &recordUpdateFixture{update: func(zone, record string, value connector.IndividualRecordInput) connector.IndividualRecord {
		if zone != zoneID || record != recordID || value.Type != "A" || value.Content != input.Content {
			t.Fatalf("upstream received the wrong target or record: %q %q %+v", zone, record, value)
		}
		return connector.IndividualRecord{ID: record, IndividualRecordInput: value}
	}}
	store := &auditMemoryStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := newTestService(fakeServerReader{mutator: mutator, err: authz.ErrForbidden}, Options{Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocked.UpdateRecord(t.Context(), actor, environmentID, serverID, zoneID, recordID, recordVersion(t, recordID), input); !errors.Is(err, authz.ErrForbidden) || mutator.calls != 0 {
		t.Fatalf("denied UpdateRecord() = %v, upstream calls = %d", err, mutator.calls)
	}

	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.UpdateRecord(t.Context(), actor, environmentID, serverID, zoneID, recordID, recordVersion(t, recordID), input)
	if err != nil || result.ID != recordID || mutator.calls != 1 || len(store.events) != 2 {
		t.Fatalf("UpdateRecord() = %+v, %v, upstream calls = %d, audit events = %d", result, err, mutator.calls, len(store.events))
	}
	event := store.events[1]
	if event.Action != string(audit.ActionRecordUpdate) || event.Status != string(audit.StatusSucceeded) || event.ZoneID == nil || *event.ZoneID != zoneID {
		t.Fatalf("unexpected record audit event: %+v", event)
	}
	var details map[string]string
	if err := json.Unmarshal(event.Details, &details); err != nil || details["record_id"] != recordID || details["record_name"] != input.Name {
		t.Fatalf("record audit details = %v, %v", details, err)
	}
}

type recordUpdateFixture struct {
	connector.ZoneMutator
	connector.IndividualRecordOperations
	update func(string, string, connector.IndividualRecordInput) connector.IndividualRecord
	calls  int
}

func (f *recordUpdateFixture) GetRecord(_ context.Context, _, id string) (connector.IndividualRecord, error) {
	return connector.IndividualRecord{ID: id}, nil
}
func (f *recordUpdateFixture) UpdateRecord(_ context.Context, zoneID, recordID string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	f.calls++
	return f.update(zoneID, recordID, input), nil
}
