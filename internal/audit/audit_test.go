package audit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type memoryStore struct {
	events           []db.AuditEventRecord
	environment      map[uuid.UUID]db.EnvironmentRecord
	servers          map[uuid.UUID]db.ServerRecord
	users            map[uuid.UUID]db.UserRecord
	accounts         map[uuid.UUID]db.ServiceAccountRecord
	groups           map[uuid.UUID]db.GroupRecord
	environmentReads int
	serverReads      int
}

func (s *memoryStore) ListAuditFilterChoices(context.Context, db.AuditFilterChoiceFilter) ([]db.AuditFilterChoiceRecord, error) {
	return []db.AuditFilterChoiceRecord{}, nil
}

func (s *memoryStore) UserByID(_ context.Context, id uuid.UUID) (db.UserRecord, error) {
	record, ok := s.users[id]
	if !ok {
		return db.UserRecord{}, db.ErrUserNotFound
	}
	return record, nil
}

func (s *memoryStore) GlobalServiceAccountByID(_ context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	record, ok := s.accounts[id]
	if !ok {
		return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
	}
	return record, nil
}

func (s *memoryStore) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	s.environmentReads++
	record, ok := s.environment[id]
	if !ok {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	return record, nil
}

func (s *memoryStore) ServerByID(_ context.Context, id uuid.UUID) (db.ServerRecord, error) {
	s.serverReads++
	record, ok := s.servers[id]
	if !ok {
		return db.ServerRecord{}, db.ErrServerNotFound
	}
	return record, nil
}

func (s *memoryStore) GroupByID(_ context.Context, id uuid.UUID) (db.GroupRecord, error) {
	record, ok := s.groups[id]
	if !ok {
		return db.GroupRecord{}, db.ErrGroupNotFound
	}
	return record, nil
}

func (s *memoryStore) CreateAuditEvent(_ context.Context, event db.AuditEventRecord) (db.AuditEventRecord, error) {
	s.events = append(s.events, event)
	return event, nil
}

func (s *memoryStore) FinalizeAuditEvent(_ context.Context, id uuid.UUID, finalization db.AuditEventFinalization) (db.AuditEventRecord, error) {
	status, details, errorCode, completedAt := finalization.Status, finalization.Details, finalization.ErrorCode, finalization.CompletedAt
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
			s.events[index].Status, s.events[index].Details, s.events[index].ErrorCode, s.events[index].CompletedAt = status, value, errorCode, &completedAt
			if s.events[index].EnvironmentID == nil {
				s.events[index].EnvironmentID = finalization.EnvironmentID
			}
			if s.events[index].ServerID == nil {
				s.events[index].ServerID = finalization.ServerID
			}
			if s.events[index].ZoneID == nil {
				s.events[index].ZoneID = finalization.ZoneID
			}
			return s.events[index], nil
		}
	}
	return db.AuditEventRecord{}, db.ErrAuditEventNotFound
}

func (s *memoryStore) ListAuditEvents(context.Context, db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	return append([]db.AuditEventRecord(nil), s.events...), nil
}

func TestWriterSelectsDisplayDetailsAndSupportsStartedFinalizedLifecycle(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &memoryStore{
		environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}},
		servers:     map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID}},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	requestID := uuid.NewString()
	handle, err := writer.Start(context.Background(), Input{
		EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(uuid.NewString()), Action: ActionZoneCreate,
		ResourceType: "zone", ResourceID: "zone.example.", RequestID: requestID,
		Details: map[string]string{"zone_name": "token.example.", "display_name": "Password operations", "password": "excluded", "api_key": "excluded", "request_body": "excluded", "zone_kind": "primary", "outcome": "started"},
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	started := decodeDetails(store.events[0].Details)
	if started["zone_name"] != "token.example." || started["display_name"] != "Password operations" {
		t.Fatalf("started details = %#v; want selected display metadata and server reference", started)
	}
	if err := writer.Finalize(context.Background(), handle, StatusSucceeded, "", Completion{Details: map[string]string{"outcome": "accepted", "display_name": "line\nbreak", "api_key": "excluded"}}); err != nil {
		t.Fatalf("Finalize() error = %v", err)
	}
	if len(store.events) != 1 || store.events[0].Status != string(StatusSucceeded) {
		t.Fatalf("events = %#v, want one finalized event", store.events)
	}
	if strings.Contains(string(store.events[0].Details), "excluded") {
		t.Fatalf("audit details retained fields outside the event metadata: %s", store.events[0].Details)
	}
	if store.events[0].CompletedAt == nil {
		t.Fatal("finalized event has no completion timestamp")
	}
	if !strings.Contains(string(store.events[0].Details), serverID.String()) {
		t.Fatalf("server reference missing from finalized details: %s", store.events[0].Details)
	}
	finalized := decodeDetails(store.events[0].Details)
	if finalized["outcome"] != "accepted" || finalized["zone_name"] != "token.example." || finalized["display_name"] != "Password operations" {
		t.Fatalf("finalized details = %#v; want terminal outcome and original display metadata", finalized)
	}
}

func TestWriterBoundsDisplayMetadata(t *testing.T) {
	writer, err := NewWriter(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	event, err := writer.Record(t.Context(), Input{
		Actor: authz.User(uuid.NewString()), Action: ActionServerTest, ResourceType: "server", RequestID: uuid.NewString(),
		Details: map[string]string{
			"resource_name": strings.Repeat("x", 2049), "server_name": "line\nbreak", "actor_name": string([]byte{0xff}),
			"actor_email": "nul\x00@example.test", "error_detail": "Record token.example. has invalid content", "test_code": "invalid_server",
		},
	}, StatusFailed, "invalid_server")
	if err != nil {
		t.Fatal(err)
	}
	if event.Details["resource_name"] != "" || event.Details["server_name"] != "" || event.Details["actor_name"] != "" || event.Details["actor_email"] != "" || event.Details["error_detail"] != "Record token.example. has invalid content" || event.Details["test_code"] != "invalid_server" {
		t.Fatalf("bounded details = %#v; want the rejection reason and application code", event.Details)
	}
}

func TestWriterCapturesImmutableHumanSnapshots(t *testing.T) {
	environmentID, serverID, actorID := uuid.New(), uuid.New(), uuid.New()
	for _, target := range []struct {
		kind, id, name string
		action         Action
	}{
		{"rrset", "www.example.test./A", "", ActionRRsetReplace},
		{"server", serverID.String(), "Secret DNS", ActionServerUpdate},
		{"environment", environmentID.String(), "Production", ActionEnvironmentUpdate},
	} {
		t.Run(target.kind, func(t *testing.T) {
			store := &memoryStore{
				environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID, Name: "Production"}},
				servers:     map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID, Name: "Secret DNS", ProviderID: "powerdns-authoritative"}},
				users:       map[uuid.UUID]db.UserRecord{actorID: {ID: actorID, Email: "token-operator@example.test", DisplayName: "Token operator"}},
			}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			input := Input{EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(actorID.String()), Action: target.action, ResourceType: target.kind, ResourceID: target.id, RequestID: uuid.NewString()}
			switch target.kind {
			case "environment":
				input.EnvironmentID = nil
			case "server":
				input.ServerID = nil
			}
			if _, err := writer.Start(context.Background(), input); err != nil {
				t.Fatal(err)
			}
			if event := store.events[0]; event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverID {
				t.Fatalf("snapshot lost canonical scope identifiers: %+v", event)
			}
			var details map[string]string
			if err := json.Unmarshal(store.events[0].Details, &details); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{"environment_name": "Production", "server_id": serverID.String(), "server_name": "Secret DNS", "server_provider": "powerdns-authoritative", "actor_id": actorID.String(), "actor_name": "Token operator", "actor_email": "token-operator@example.test", "resource_name": target.name} {
				if details[key] != want {
					t.Fatalf("snapshot %s = %q, want %q (all details: %#v)", key, details[key], want, details)
				}
			}
			if store.environmentReads != 1 || store.serverReads != 1 {
				t.Fatalf("snapshot lookups = %d environment, %d server; want one of each", store.environmentReads, store.serverReads)
			}
		})
	}
}

func TestWriterFinalizationRetainsDeletedResourceSnapshot(t *testing.T) {
	accountID := uuid.New()
	store := &memoryStore{
		accounts: map[uuid.UUID]db.ServiceAccountRecord{
			accountID: {ID: accountID, Name: "automation", Status: "active"},
		},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := writer.Start(context.Background(), Input{
		Actor: authz.User(uuid.NewString()), Action: ActionGlobalServiceAccountDelete,
		ResourceType: "service_account", ResourceID: accountID.String(), RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(store.accounts, accountID)
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{}); err != nil {
		t.Fatal(err)
	}
	details := decodeDetails(store.events[0].Details)
	if details["service_account_id"] != accountID.String() || details["service_account_name"] != "automation" {
		t.Fatalf("finalized details = %#v; want immutable service-account snapshot", details)
	}
}

func TestWriterFinalizationRetainsDeletedScopeAndActorSnapshots(t *testing.T) {
	environmentID, serverID, actorID := uuid.New(), uuid.New(), uuid.New()
	store := &memoryStore{
		environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID, Name: "Production"}},
		servers:     map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID, Name: "Primary DNS"}},
		users:       map[uuid.UUID]db.UserRecord{actorID: {ID: actorID, DisplayName: "Operator", Email: "operator@example.test"}},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := writer.Start(t.Context(), Input{
		EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(actorID.String()),
		Action: ActionServerDetach, ResourceType: "server", ResourceID: serverID.String(), RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(store.environment, environmentID)
	delete(store.servers, serverID)
	delete(store.users, actorID)
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{}); err != nil {
		t.Fatal(err)
	}
	event := eventFromRecord(store.events[0])
	if event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverID || event.ActorID == nil || *event.ActorID != actorID || event.ResourceID != serverID.String() {
		t.Fatalf("finalized event lost a historical identifier: %+v", event)
	}
	for key, want := range map[string]string{
		"environment_id": environmentID.String(), "environment_name": "Production",
		"server_id": serverID.String(), "server_name": "Primary DNS", "resource_name": "Primary DNS",
		"actor_id": actorID.String(), "actor_name": "Operator", "actor_email": "operator@example.test",
	} {
		if event.Details[key] != want {
			t.Fatalf("finalized snapshot %s = %q, want %q", key, event.Details[key], want)
		}
	}
	if store.environmentReads != 1 || store.serverReads != 1 {
		t.Fatal("finalization looked up deleted scope records instead of preserving their snapshots")
	}
}

func TestWriterKeepsFailedGrantIdentifierWithoutResolvingTarget(t *testing.T) {
	groupID := uuid.New()
	store := &memoryStore{groups: map[uuid.UUID]db.GroupRecord{
		groupID: {ID: groupID, Name: "Token administrators"},
	}}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	event, err := writer.Record(context.Background(), Input{
		Actor: authz.User(uuid.NewString()), Action: ActionEnvironmentGrantDelete, ResourceType: "grant", ResourceID: groupID.String(), RequestID: uuid.NewString(),
		Details: map[string]string{"principal_kind": string(authz.PrincipalGroup)},
	}, StatusFailed, "operation_failed")
	if err != nil {
		t.Fatal(err)
	}
	if event.ResourceID != groupID.String() || event.Details["principal_kind"] != string(authz.PrincipalGroup) {
		t.Fatalf("grant identifier was lost: %+v", event)
	}
	for _, key := range []string{"group_id", "group_name", "resource_name"} {
		if event.Details[key] != "" {
			t.Fatalf("failed grant contains unverified target %s", key)
		}
	}
}

func TestWriterKeepsTokenIdentifierButDropsTokenSecret(t *testing.T) {
	store := &memoryStore{}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	tokenID := uuid.New()
	handle, err := writer.Start(context.Background(), Input{
		Actor: authz.User(uuid.NewString()), Action: ActionTokenCreate, ResourceType: "service_account_token", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Finalize(context.Background(), handle, StatusSucceeded, "", Completion{Details: map[string]string{"token_id": tokenID.String(), "token": "must-not-persist"}}); err != nil {
		t.Fatal(err)
	}
	details := string(store.events[0].Details)
	if !strings.Contains(details, tokenID.String()) || strings.Contains(details, "must-not-persist") {
		t.Fatalf("details = %s; want token id without token secret", details)
	}
}

func TestWriterSnapshotsTokenOwnerForRevocation(t *testing.T) {
	tokenID, accountID := uuid.New(), uuid.New()
	store := &memoryStore{accounts: map[uuid.UUID]db.ServiceAccountRecord{
		accountID: {ID: accountID, Name: "automation"},
	}}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	_, err = writer.Record(context.Background(), Input{
		Actor: authz.User(uuid.NewString()), Action: ActionTokenDelete, ResourceType: "service_account_token", ResourceID: tokenID.String(), RequestID: uuid.NewString(),
		Details: map[string]string{"service_account_id": accountID.String(), "token_id": tokenID.String()},
	}, StatusSucceeded, "")
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if got := string(store.events[0].Details); !strings.Contains(got, `"service_account_id":"`+accountID.String()+`"`) || !strings.Contains(got, `"service_account_name":"automation"`) || !strings.Contains(got, `"token_id":"`+tokenID.String()+`"`) {
		t.Fatalf("details = %s; want token owner snapshot", got)
	}
}

func TestWriterRejectsUnknownActionsAndInvalidActors(t *testing.T) {
	writer, err := NewWriter(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	input := Input{Actor: authz.User(uuid.NewString()), Action: Action("not-a-policy"), ResourceType: "environment", RequestID: uuid.NewString()}
	if _, err := writer.Record(context.Background(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("unknown action error = %v, want ErrInvalidEvent", err)
	}
	input.Action = ActionEnvironmentCreate
	input.Actor = authz.User("not-a-uuid")
	if _, err := writer.Record(context.Background(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("invalid actor error = %v, want ErrInvalidEvent", err)
	}
	input.Actor = authz.Principal{Kind: authz.PrincipalKind("unknown"), ID: ""}
	if _, err := writer.Record(context.Background(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("unknown actor kind error = %v, want ErrInvalidEvent", err)
	}
}

func TestCursorRoundTripAndValidation(t *testing.T) {
	id, created := uuid.New(), time.Now().UTC().Truncate(time.Microsecond)
	cursor := EncodeCursor(created, id)
	gotTime, gotID, err := DecodeCursor(cursor)
	if err != nil || !gotTime.Equal(created) || gotID != id {
		t.Fatalf("cursor round trip = %v, %v, %v", gotTime, gotID, err)
	}
	if _, _, err := DecodeCursor("not-a-cursor"); !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("invalid cursor error = %v, want ErrInvalidCursor", err)
	}
}

func TestPersonalCredentialAuditRetainsOwnerAndCredentialReference(t *testing.T) {
	store := &memoryStore{}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.NewString())
	actor.CredentialID = uuid.NewString()
	handle, err := writer.Start(t.Context(), Input{
		Actor: actor, Action: ActionRRsetReplace, ResourceType: "rrset", RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{}); err != nil {
		t.Fatal(err)
	}
	var details map[string]string
	if err := json.Unmarshal(store.events[0].Details, &details); err != nil {
		t.Fatal(err)
	}
	if store.events[0].ActorID == nil || *store.events[0].ActorID != uuid.MustParse(actor.ID) || details["credential_id"] != actor.CredentialID {
		t.Fatal("audit lost the owner or the non-secret credential reference")
	}
}

func TestWriterKeepsReferencesAndSnapshotsWithinRequestedEnvironment(t *testing.T) {
	environmentID, missingEnvironmentID, otherEnvironmentID := uuid.New(), uuid.New(), uuid.New()
	serverID, missingServerID, otherServerID := uuid.New(), uuid.New(), uuid.New()
	for _, test := range []struct {
		name                    string
		environmentID, serverID *uuid.UUID
		resourceID              uuid.UUID
		wantSnapshot            bool
	}{
		{"valid", &environmentID, &serverID, serverID, true},
		{"missing environment", &missingEnvironmentID, &serverID, serverID, false},
		{"missing environment resource", &missingEnvironmentID, nil, serverID, false},
		{"both missing", &missingEnvironmentID, &missingServerID, missingServerID, false},
		{"missing server", &environmentID, &missingServerID, missingServerID, false},
		{"cross environment", &environmentID, &otherServerID, otherServerID, false},
		{"cross environment resource", &environmentID, nil, otherServerID, false},
		{"global resource", nil, nil, serverID, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &memoryStore{
				environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID, Name: "Production"}},
				servers: map[uuid.UUID]db.ServerRecord{
					serverID:      {ID: serverID, EnvironmentID: environmentID, Name: "Primary DNS", ProviderID: "powerdns-authoritative"},
					otherServerID: {ID: otherServerID, EnvironmentID: otherEnvironmentID, Name: "Private DNS", ProviderID: "powerdns-authoritative"},
				},
			}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			event, err := writer.Record(t.Context(), Input{
				EnvironmentID: test.environmentID, ServerID: test.serverID, Actor: authz.User(uuid.NewString()),
				Action: ActionServerUpdate, ResourceType: "server", ResourceID: test.resourceID.String(), RequestID: uuid.NewString(),
			}, StatusFailed, "operation_failed")
			if err != nil {
				t.Fatal(err)
			}
			if test.environmentID != nil {
				if event.EnvironmentID == nil || *event.EnvironmentID != *test.environmentID {
					t.Fatalf("environment reference = %v, want %v", event.EnvironmentID, test.environmentID)
				}
			} else if event.EnvironmentID != nil {
				t.Fatalf("environment reference = %v, want nil", event.EnvironmentID)
			}
			wantServerID := test.serverID
			if wantServerID == nil {
				wantServerID = &test.resourceID
			}
			if event.ServerID == nil || *event.ServerID != *wantServerID || event.Details["server_id"] != wantServerID.String() {
				t.Fatalf("server reference = %v, details = %#v; want %v", event.ServerID, event.Details, wantServerID)
			}
			if (event.Details["server_name"] != "") != test.wantSnapshot || (event.Details["server_provider"] != "") != test.wantSnapshot {
				t.Fatalf("server snapshot = %#v; want present %v", event.Details, test.wantSnapshot)
			}
			if !test.wantSnapshot && event.Details["resource_name"] != "" {
				t.Fatalf("resource name = %q; want no out-of-scope server metadata", event.Details["resource_name"])
			}
		})
	}
}

func (*memoryStore) Begin(context.Context) (*db.Transaction, error) { return nil, ErrAuditUnavailable }
func (*memoryStore) BeginWithAdvisoryLock(context.Context, int64) (*db.Transaction, error) {
	return nil, ErrAuditUnavailable
}

func TestWriterPreservesValidUnicodeNamesAndDropsObsoleteConnectionFields(t *testing.T) {
	store := &memoryStore{}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.Repeat("界", 200)
	endpoint := "https://dns.example.test/" + strings.Repeat("x", 1000)
	metadata := map[string]string{"actor_name": name, "resource_name": name, "environment_name": name, "server_name": name, "server_base_url": endpoint, "server_slug": "obsolete"}
	event, err := writer.Record(t.Context(), Input{Actor: authz.User(uuid.NewString()), Action: ActionServerTest, ResourceType: "server", RequestID: uuid.NewString(), Details: metadata}, StatusSucceeded, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, obsolete := range []string{"server_base_url", "server_slug"} {
		if _, exists := event.Details[obsolete]; exists {
			t.Fatalf("obsolete %s was retained", obsolete)
		}
		delete(metadata, obsolete)
	}
	for key, want := range metadata {
		if event.Details[key] != want {
			t.Fatalf("valid %s was lost from audit metadata", key)
		}
	}
}

func TestWriterUsesCharacterBoundsForResourceIdentifiers(t *testing.T) {
	for _, test := range []struct {
		name, value string
		wantError   bool
	}{
		{"at limit", strings.Repeat("界", 255), false},
		{"over limit", strings.Repeat("界", 256), true},
		{"invalid utf8", string([]byte{0xff}), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &memoryStore{}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			handle, err := writer.Start(t.Context(), Input{Actor: authz.User(uuid.NewString()), Action: ActionRRsetReplace, ResourceType: "rrset", ResourceID: test.value, ZoneID: test.value, RRsetName: test.value, RRsetType: "TXT", RequestID: uuid.NewString()})
			if test.wantError {
				if !errors.Is(err, ErrInvalidEvent) || len(store.events) != 0 {
					t.Fatalf("invalid identifier reached storage: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{ZoneID: test.value}); err != nil {
				t.Fatal(err)
			}
			event := store.events[0]
			if event.ZoneID == nil || *event.ZoneID != test.value || event.ResourceID == nil || *event.ResourceID != test.value || event.RRsetName == nil || *event.RRsetName != test.value {
				t.Fatal("audit lifecycle changed a valid multibyte identifier")
			}
		})
	}
}
