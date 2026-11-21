package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/connectortest"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

type auditMemoryStore struct {
	events      []db.AuditEventRecord
	err         error
	finalizeErr error
	environment map[uuid.UUID]db.EnvironmentRecord
	servers     map[uuid.UUID]db.ServerRecord
}

func (s *auditMemoryStore) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	record, ok := s.environment[id]
	if !ok {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	return record, nil
}

func (s *auditMemoryStore) ServerByID(_ context.Context, id uuid.UUID) (db.ServerRecord, error) {
	record, ok := s.servers[id]
	if !ok {
		return db.ServerRecord{}, db.ErrServerNotFound
	}
	return record, nil
}

func (*auditMemoryStore) UserByID(context.Context, uuid.UUID) (db.UserRecord, error) {
	return db.UserRecord{}, db.ErrUserNotFound
}

func (*auditMemoryStore) GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error) {
	return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
}

func (s *auditMemoryStore) CreateAuditEvent(_ context.Context, event db.AuditEventRecord) (db.AuditEventRecord, error) {
	if s.err != nil {
		return db.AuditEventRecord{}, s.err
	}
	s.events = append(s.events, event)
	return event, nil
}

func (s *auditMemoryStore) FinalizeAuditEvent(_ context.Context, id uuid.UUID, finalization db.AuditEventFinalization) (db.AuditEventRecord, error) {
	status, details, errorCode, completedAt := finalization.Status, finalization.Details, finalization.ErrorCode, finalization.CompletedAt
	if s.finalizeErr != nil {
		return db.AuditEventRecord{}, s.finalizeErr
	}
	for index := range s.events {
		if s.events[index].ID == id {
			var merged map[string]string
			if err := json.Unmarshal(s.events[index].Details, &merged); err != nil {
				return db.AuditEventRecord{}, err
			}
			if err := json.Unmarshal(details, &merged); err != nil {
				return db.AuditEventRecord{}, err
			}
			value, err := json.Marshal(merged)
			if err != nil {
				return db.AuditEventRecord{}, err
			}
			s.events[index].Status = status
			s.events[index].Details = value
			s.events[index].ErrorCode = errorCode
			s.events[index].CompletedAt = &completedAt
			if s.events[index].EnvironmentID == nil {
				s.events[index].EnvironmentID = finalization.EnvironmentID
			}
			if s.events[index].ServerID == nil {
				s.events[index].ServerID = finalization.ServerID
			}
			if s.events[index].ZoneID == nil {
				s.events[index].ZoneID = finalization.ZoneID
			}
			if s.events[index].ResourceID == nil {
				s.events[index].ResourceID = finalization.ResourceID
			}
			return s.events[index], nil
		}
	}
	return db.AuditEventRecord{}, db.ErrAuditEventNotFound
}

func TestAuditFinalizationFailureKeepsPowerDNSSuccessAndIncrementsCounter(t *testing.T) {
	store := &auditMemoryStore{finalizeErr: errors.New("audit finalization unavailable")}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	mutator := &fakeZoneMutator{created: connector.Zone{ID: "zone-id", Name: "example.org.", Kind: "primary"}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	before := audit.FinalizationFailureCount()
	if _, err := service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "primary"}); err != nil {
		t.Fatalf("CreateZone() error = %v, want upstream success despite finalization failure", err)
	}
	if got := audit.FinalizationFailureCount(); got != before+1 {
		t.Fatalf("finalization failures = %d, want %d", got, before+1)
	}
}

func (s *auditMemoryStore) ListAuditEvents(context.Context, db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	return s.events, nil
}

func TestZoneMutationAuditsStartedAndFinalizedEvents(t *testing.T) {
	for _, test := range []struct{ name, zoneID string }{
		{"opaque", "opaque%2Fzone=example."},
		{"multibyte", strings.Repeat("界", 100) + "."},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &auditMemoryStore{}
			writer, err := audit.NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			mutator := &fakeZoneMutator{created: connector.Zone{ID: test.zoneID, Name: "example.org.", Kind: "primary"}}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
			if err != nil {
				t.Fatal(err)
			}
			environmentID, serverID := uuid.New(), uuid.New()
			if _, err := service.CreateZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, ZoneCreateInput{Name: "example.org.", Kind: "primary"}); err != nil {
				t.Fatalf("CreateZone() error = %v", err)
			}
			if mutator.lastCreate.Name != "example.org." || len(store.events) != 1 {
				t.Fatalf("mutation/event = %#v / %#v", mutator.lastCreate, store.events)
			}
			if store.events[0].Status != string(audit.StatusSucceeded) || store.events[0].CompletedAt == nil {
				t.Fatalf("finalized event = %#v", store.events[0])
			}
			if event := store.events[0]; event.ZoneID == nil || *event.ZoneID != test.zoneID || event.ResourceID == nil || *event.ResourceID != "example.org." {
				t.Fatalf("created zone identity = %#v; want authoritative scope ID and original requested name", event)
			}
		})
	}
}

func TestZoneAuditFinalizationRetainsHumanSnapshots(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &auditMemoryStore{
		environment: map[uuid.UUID]db.EnvironmentRecord{
			environmentID: {ID: environmentID, Name: "Production"},
		},
		servers: map[uuid.UUID]db.ServerRecord{
			serverID: {ID: serverID, EnvironmentID: environmentID, Name: "Primary DNS", ProviderID: "powerdns-authoritative"},
		},
	}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	const zoneID = "opaque-zone-id"
	mutator := &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{ID: zoneID, Name: "example.org.", Kind: "primary"}}}
	mutator.onDelete = func() {
		delete(store.environment, environmentID)
		delete(store.servers, serverID)
		mutator.zone = connector.Zone{}
	}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.DeleteZone(t.Context(), authz.User(uuid.NewString()), environmentID, serverID, zoneID); err != nil {
		t.Fatal(err)
	}
	if len(store.events) != 1 || mutator.deletes != 1 || mutator.metadataCalls != 1 {
		t.Fatalf("audit events=%d, deletes=%d, metadata reads=%d; want one each", len(store.events), mutator.deletes, mutator.metadataCalls)
	}
	event := store.events[0]
	var details map[string]string
	if err := json.Unmarshal(event.Details, &details); err != nil {
		t.Fatal(err)
	}
	if details["environment_name"] != "Production" || details["server_name"] != "Primary DNS" || details["zone_name"] != "example.org." || details["zone_kind"] != "primary" {
		t.Fatalf("finalized details = %#v; want names captured before deletion", details)
	}
	if event.Status != string(audit.StatusSucceeded) || event.ZoneID == nil || *event.ZoneID != zoneID || event.ResourceID == nil || *event.ResourceID != zoneID {
		t.Fatalf("finalized deletion = %#v; want original opaque zone identity and success", event)
	}
}

func TestFailedZoneOperationsRetainKnownMetadata(t *testing.T) {
	const zoneID = "opaque-zone-id"
	zone := connector.Zone{ID: zoneID, Name: "example.test.", Kind: "primary"}
	actor, environmentID, serverID := authz.User(uuid.NewString()), uuid.New(), uuid.New()
	secondary := "secondary"
	for _, test := range []struct {
		name    string
		mutator connector.ZoneMutator
		invoke  func(*Service) error
		want    error
		kind    string
	}{
		{
			name: "rejected notification", kind: "primary", want: ErrZoneValidation,
			mutator: &fakeActionMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: zone}, metadataActions: []connector.ZoneAction{connector.ActionNotify}}, actionErr: &connector.Error{Kind: connector.ErrValidation}},
			invoke: func(service *Service) error {
				_, err := service.NotifyZone(t.Context(), actor, environmentID, serverID, zoneID)
				return err
			},
		},
		{
			name: "unsupported secondary conversion", kind: "primary", want: ErrZoneUnsupported,
			mutator: &fakeZoneMutator{updateResult: &connector.ZoneUpdateResult{Previous: &connector.ZoneMetadata{ID: zoneID, Name: zone.Name, Kind: zone.Kind}}, updateErr: connector.ErrUnsupported},
			invoke: func(service *Service) error {
				_, err := service.UpdateZone(t.Context(), actor, environmentID, serverID, zoneID, ZoneUpdateInput{Kind: secondary})
				return err
			},
		},
		{
			name: "secondary readback unavailable", kind: "secondary", want: ErrZoneTimeout,
			mutator: &fakeZoneMutator{updateResult: &connector.ZoneUpdateResult{Previous: &connector.ZoneMetadata{ID: zoneID, Name: zone.Name, Kind: secondary}}, fakeZoneReader: fakeZoneReader{err: &connector.Error{Kind: connector.ErrTimeout}}},
			invoke: func(service *Service) error {
				_, err := service.UpdateZone(t.Context(), actor, environmentID, serverID, zoneID, ZoneUpdateInput{Kind: secondary})
				return err
			},
		},
		{
			name: "rejected deletion", kind: "primary", want: ErrZoneValidation,
			mutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: zone}, deleteErr: &connector.Error{Kind: connector.ErrValidation}},
			invoke: func(service *Service) error {
				return service.DeleteZone(t.Context(), actor, environmentID, serverID, zoneID)
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &auditMemoryStore{}
			writer, err := audit.NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			service, err := newTestService(fakeServerReader{mutator: test.mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
			if err != nil {
				t.Fatal(err)
			}
			if err := test.invoke(service); !errors.Is(err, test.want) {
				t.Fatalf("operation = %v, want %v", err, test.want)
			}
			if len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) {
				t.Fatalf("audit events = %#v; want one failed event", store.events)
			}
			event := store.events[0]
			var details map[string]string
			if err := json.Unmarshal(event.Details, &details); err != nil {
				t.Fatal(err)
			}
			if event.ZoneID == nil || *event.ZoneID != zoneID || details["zone_id"] != zoneID || details["zone_name"] != zone.Name || details["zone_kind"] != test.kind {
				t.Fatalf("failed event = %#v / %#v; want original identifier and known metadata", event, details)
			}
		})
	}
}

func TestAuditFailurePreventsPowerDNSMutation(t *testing.T) {
	store := &auditMemoryStore{err: errors.New("audit storage unavailable")}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	mutator := &fakeZoneMutator{created: connector.Zone{ID: "zone-id", Name: "example.org.", Kind: "primary"}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "primary"})
	if err == nil || mutator.lastCreate.Name != "" {
		t.Fatalf("CreateZone() = %v, mutation input = %#v; audit failure must gate outbound call", err, mutator.lastCreate)
	}
}

func TestMissingServerAuditPreservesRequestedIdentifiers(t *testing.T) {
	store := &auditMemoryStore{environment: map[uuid.UUID]db.EnvironmentRecord{}, servers: map[uuid.UUID]db.ServerRecord{}}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	service, err := newTestService(fakeServerReader{err: server.ErrServerNotFound}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	environmentID, serverID := uuid.New(), uuid.New()
	if _, err := service.RectifyZone(context.Background(), authz.User(uuid.NewString()), environmentID, serverID, "example.org."); !errors.Is(err, ErrServerNotFound) {
		t.Fatalf("rectify missing server = %v", err)
	}
	if len(store.events) != 1 || store.events[0].EnvironmentID == nil || *store.events[0].EnvironmentID != environmentID || store.events[0].ServerID == nil || *store.events[0].ServerID != serverID {
		t.Fatalf("audit event = %#v; want requested environment and server IDs retained", store.events)
	}
	if event := store.events[0]; event.Status != string(audit.StatusFailed) || event.ErrorCode == nil || *event.ErrorCode != "not_found" {
		t.Fatalf("missing-server audit result = %#v; want failed/not_found", event)
	}
}

func TestPowerDNSAuthorizationDenialIsAuditedBeforeMutation(t *testing.T) {
	store := &auditMemoryStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	mutationCalls := 0
	mutator := &fakeZoneMutator{}
	service, err := newTestService(fakeServerReader{err: authz.ErrForbidden, mutator: mutator, mutationCalls: &mutationCalls}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "primary"})
	if !errors.Is(err, authz.ErrForbidden) || mutationCalls != 1 || mutator.lastCreate.Name != "" {
		t.Fatalf("CreateZone() error = %v, server client calls = %d, upstream input = %#v; want forbidden before any upstream mutation", err, mutationCalls, mutator.lastCreate)
	}
	if len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) || store.events[0].ErrorCode == nil || *store.events[0].ErrorCode != "forbidden" {
		t.Fatalf("audit events = %#v; want one forbidden failure", store.events)
	}
}

func TestPowerDNSTimeoutIsRecordedAsOutcomeUnknown(t *testing.T) {
	store := &auditMemoryStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	mutator := &fakeZoneMutator{createErr: &connector.Error{Kind: connector.ErrTimeout}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "primary"})
	if !errors.Is(err, ErrZoneMutationUncertain) || len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) || store.events[0].ErrorCode == nil || *store.events[0].ErrorCode != "dns_provider_outcome_unknown" {
		t.Fatalf("timeout result/event = %v / %#v", err, store.events)
	}
}

func TestCreateZoneUnreadableResponseIsOutcomeUnknown(t *testing.T) {
	provider := connectorhost.NewProvider(connectortest.Wasm(t), connectorhost.HTTPOptions{})
	if err := provider.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close(context.WithoutCancel(t.Context())) })
	for _, test := range []struct {
		name string
		body string
		kind error
	}{
		{name: "malformed JSON", body: "{", kind: connector.ErrMalformed},
		{name: "oversized response", body: strings.Repeat("x", 32<<10), kind: connector.ErrResponseTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			var posts atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodPost || request.URL.Path != "/create_zone" {
					t.Errorf("unexpected fixture request: %s %s", request.Method, request.URL.Path)
					response.WriteHeader(http.StatusNotFound)
					return
				}
				posts.Add(1)
				response.Header().Set("Content-Type", "application/json")
				response.WriteHeader(http.StatusCreated)
				_, _ = response.Write([]byte(test.body))
			}))
			defer upstream.Close()
			client, err := provider.Connect(connector.ConnectionConfig{Settings: map[string]string{"endpoint": upstream.URL}})
			if err != nil {
				t.Fatal(err)
			}
			store := &auditMemoryStore{}
			writer, err := audit.NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			service, err := newTestService(fakeServerReader{mutator: client}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.CreateZone(t.Context(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "native"})
			if posts.Load() != 1 {
				t.Fatalf("fixture POST count = %d, want one mutation", posts.Load())
			}
			if !errors.Is(err, ErrZoneMutationUncertain) || !errors.Is(err, ErrZoneMalformed) || !errors.Is(err, test.kind) {
				t.Fatalf("CreateZone() = %v, want uncertain malformed response preserving %v", err, test.kind)
			}
			if len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) || store.events[0].ErrorCode == nil || *store.events[0].ErrorCode != "dns_provider_outcome_unknown" {
				t.Fatalf("audit events = %#v, want one outcome-unknown event", store.events)
			}
			if connector.ErrorStatusCode(err) != http.StatusCreated {
				t.Fatalf("upstream status = %d, want 201 preserved", connector.ErrorStatusCode(err))
			}
		})
	}
}

func TestPowerDNSValidationDiagnosticIsRecordedInAudit(t *testing.T) {
	store := &auditMemoryStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	mutator := &fakeZoneMutator{createErr: &connector.Error{Kind: connector.ErrValidation, StatusCode: 422, Code: "validation_failed", Detail: "rrset content is invalid"}}
	service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateZone(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), ZoneCreateInput{Name: "example.org.", Kind: "primary"})
	if !errors.Is(err, ErrZoneValidation) || len(store.events) != 1 {
		t.Fatalf("CreateZone() = %v, events = %#v", err, store.events)
	}
	var details map[string]string
	if unmarshalErr := json.Unmarshal(store.events[0].Details, &details); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	if details["error_detail"] != "rrset content is invalid" || details["upstream_status"] != "422" {
		t.Fatalf("failure details = %#v, want bounded PowerDNS diagnostic", details)
	}
}

func TestRRsetAuditResourceIDFallsBackToBoundedFields(t *testing.T) {
	label := strings.Repeat("é", 31) + "a"
	for _, test := range []struct {
		name, owner string
		omitID      bool
	}{
		{"over character limit", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62) + ".", true},
		{"multibyte within character limit", strings.Join([]string{label, label, label, strings.Repeat("é", 30) + "a"}, ".") + ".", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			longName := test.owner
			store := &auditMemoryStore{}
			writer, err := audit.NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			mutator := &fakeRRsetMutator{fakeZoneMutator: &fakeZoneMutator{fakeZoneReader: fakeZoneReader{zone: connector.Zone{
				RRsets: []connector.RRset{{Name: longName, Type: "A", TTL: 300, Records: []connector.Record{{Content: "192.0.2.1"}}}},
			}}}}
			service, err := newTestService(fakeServerReader{mutator: mutator}, Options{Authorizer: allowDNSAuthorizer{}, Audit: writer})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.ReplaceRRset(context.Background(), authz.User(uuid.NewString()), uuid.New(), uuid.New(), "example.org.", RRsetReplaceInput{
				Name: longName, Type: "A", TTL: 300, Records: []Record{{Content: "192.0.2.1"}},
			}); err != nil {
				t.Fatalf("ReplaceRRset() error = %v", err)
			}
			if len(store.events) != 1 {
				t.Fatalf("audit events = %d, want 1", len(store.events))
			}
			event := store.events[0]
			if test.omitID && event.ResourceID != nil || !test.omitID && (event.ResourceID == nil || *event.ResourceID != longName+"/A") {
				t.Fatalf("resource id = %v, omit = %t", event.ResourceID, test.omitID)
			}
			if event.RRsetName == nil || *event.RRsetName != longName || event.RRsetType == nil || *event.RRsetType != "A" {
				t.Fatalf("rrset identity = %#v/%#v, want dedicated fields", event.RRsetName, event.RRsetType)
			}
		})
	}
}

func (*auditMemoryStore) GroupByID(context.Context, uuid.UUID) (db.GroupRecord, error) {
	return db.GroupRecord{}, db.ErrGroupNotFound
}
func (*auditMemoryStore) Begin(context.Context) (*db.Transaction, error) {
	return nil, audit.ErrAuditUnavailable
}
func (*auditMemoryStore) BeginWithAdvisoryLock(context.Context, int64) (*db.Transaction, error) {
	return nil, audit.ErrAuditUnavailable
}
