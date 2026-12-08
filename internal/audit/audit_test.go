package audit

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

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

func (*memoryStore) BeginLocked(context.Context) (*db.Transaction, error) {
	return nil, db.ErrInvalidLock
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

func (s *memoryStore) ServerParents(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	parents := make(map[uuid.UUID]uuid.UUID, len(ids))
	for _, id := range ids {
		if record, ok := s.servers[id]; ok {
			parents[id] = record.EnvironmentID
		}
	}
	return parents, nil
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
	for i := range s.events {
		event := &s.events[i]
		if event.ID == id && event.Status == "started" {
			err := event.ApplyFinalization(finalization)
			return *event, err
		}
	}
	return db.AuditEventRecord{}, db.ErrAuditEventNotFound
}

func TestWriterFiltersMetadataOnStartAndCompletion(t *testing.T) {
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
	handle, err := writer.Start(t.Context(), Input{
		EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(uuid.New()), Action: ActionZoneCreate,
		ResourceType: "zone", ResourceID: "zone.example.", RequestID: requestID,
		Details: map[string]string{"zone_name": "token.example.", "display_name": "Password operations", "password": "excluded", "api_key": "excluded", "client_secret": "excluded", "request_body": "excluded", "zone_kind": "primary", "outcome": "started"},
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if len(store.events) != 1 || store.events[0].ID != handle.ID || store.events[0].RequestID != requestID ||
		store.events[0].Status != string(StatusStarted) || store.events[0].CompletedAt != nil {
		t.Fatal("start did not persist a single correlated pending event")
	}
	var started map[string]string
	if err := json.Unmarshal(store.events[0].Details, &started); err != nil {
		t.Fatal(err)
	}
	if started["zone_name"] != "token.example." || started["server_id"] != serverID.String() ||
		started["display_name"] != "Password operations" || strings.Contains(string(store.events[0].Details), "excluded") {
		t.Fatalf("unexpected start metadata: %#v", started)
	}
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{Details: map[string]string{"outcome": "accepted", "display_name": "line\nbreak", "api_key": "excluded"}}); err != nil {
		t.Fatalf("Finalize() error = %v", err)
	}
	if len(store.events) != 1 || store.events[0].ID != handle.ID || store.events[0].Status != string(StatusSucceeded) ||
		store.events[0].CompletedAt == nil || store.events[0].CompletedAt.IsZero() {
		t.Fatal("completion did not finalize the started event")
	}
	var details map[string]string
	started["outcome"] = "accepted"
	if err := json.Unmarshal(store.events[0].Details, &details); err != nil || !maps.Equal(details, started) {
		t.Fatalf("unexpected completion metadata: %#v, %v", details, err)
	}
}

func TestWriterBoundsDisplayMetadata(t *testing.T) {
	name := strings.Repeat("界", 200)
	writer, err := NewWriter(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	event, err := writer.Record(t.Context(), Input{
		Actor: authz.User(uuid.New()), Action: ActionGroupUpdate, ResourceType: "group", RequestID: uuid.NewString(),
		Details: map[string]string{
			"resource_name": strings.Repeat("x", 2049), "group_name": "line\nbreak", "actor_name": string([]byte{0xff}),
			"actor_email": "nul\x00@example.test", "display_name": name, "error_detail": "Group name is invalid", "error_code": "invalid_group",
		},
	}, StatusFailed, "invalid_group")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"resource_name", "group_name", "actor_name", "actor_email"} {
		if _, ok := event.Details[key]; ok {
			t.Errorf("retained invalid %s", key)
		}
	}
	if event.Details["display_name"] != name || event.Details["error_detail"] != "Group name is invalid" || event.Details["error_code"] != "invalid_group" {
		t.Fatal("lost valid Unicode name or application diagnostic")
	}
}

func TestWriterBoundsServerDiagnostics(t *testing.T) {
	name := strings.Repeat("界", 200)
	writer, err := NewWriter(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	event, err := writer.Record(t.Context(), Input{
		Actor: authz.User(uuid.New()), Action: ActionServerTest, ResourceType: "server", RequestID: uuid.NewString(),
		Details: map[string]string{
			"server_name": "line\nbreak", "environment_name": name,
			"error_detail": "Record token.example. has invalid content", "test_code": "invalid_server",
		},
	}, StatusFailed, "invalid_server")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := event.Details["server_name"]; ok {
		t.Fatal("retained invalid server name")
	}
	if event.Details["environment_name"] != name || event.Details["error_detail"] != "Record token.example. has invalid content" || event.Details["test_code"] != "invalid_server" {
		t.Fatal("lost valid Unicode name or provider diagnostic")
	}
}

func TestWriterUsesCharacterBoundsForResourceIdentifiers(t *testing.T) {
	store := &memoryStore{}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	input := Input{Actor: authz.User(uuid.New()), Action: ActionGroupCreate, ResourceType: "group", RequestID: uuid.NewString()}
	handle, err := writer.Start(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	limit := strings.Repeat("界", 255)
	for _, invalid := range []string{limit + "界", string([]byte{0xff})} {
		input.ResourceID = invalid
		if _, err := writer.Start(ctx, input); !errors.Is(err, ErrInvalidEvent) || len(store.events) != 1 {
			t.Fatalf("invalid initial identifier reached storage: %v", err)
		}
		if err := writer.Finalize(ctx, handle, StatusSucceeded, "", Completion{ResourceID: invalid}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("invalid completion identifier: %v", err)
		}
	}
	if err := writer.Finalize(ctx, handle, StatusSucceeded, "", Completion{ResourceID: limit}); err != nil {
		t.Fatal(err)
	}
	if id := store.events[0].ResourceID; id == nil || *id != limit {
		t.Fatal("completion lost a valid multibyte identifier")
	}
	input.ResourceID = limit
	event, err := writer.Record(ctx, input, StatusSucceeded, "")
	if err != nil || event.ResourceID != limit {
		t.Fatalf("initial multibyte identifier lost: %v", err)
	}
}

func TestWriterCapturesAdministratorGrantSnapshots(t *testing.T) {
	actorID, targetID := uuid.New(), uuid.New()
	store := &memoryStore{
		users: map[uuid.UUID]db.UserRecord{
			actorID:  {ID: actorID, Email: "operator@example.test", DisplayName: "Operator"},
			targetID: {ID: targetID, Email: "recipient@example.test", DisplayName: "Recipient"},
		},
		accounts: map[uuid.UUID]db.ServiceAccountRecord{targetID: {ID: targetID, Name: "Automation"}},
		groups:   map[uuid.UUID]db.GroupRecord{targetID: {ID: targetID, Name: "Operators"}},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]string{"user": "Recipient", "service_account": "Automation", "group": "Operators"} {
		input := Input{Actor: authz.User(actorID), Action: ActionGlobalAdminGrant,
			ResourceType: "global_administrator", ResourceID: targetID.String(), RequestID: uuid.NewString(),
			Details: map[string]string{"principal_kind": kind}}
		event, err := writer.Record(t.Context(), input, StatusSucceeded, "")
		if err != nil {
			t.Fatal(err)
		}
		for key, expected := range map[string]string{
			"actor_id": actorID.String(), "actor_name": "Operator", "actor_email": "operator@example.test",
			"resource_name": want, kind + "_name": want, kind + "_id": targetID.String(),
		} {
			if event.Details[key] != expected {
				t.Errorf("%s snapshot %s = %q, want %q", kind, key, event.Details[key], expected)
			}
		}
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
				servers:     map[uuid.UUID]db.ServerRecord{serverID: {ID: serverID, EnvironmentID: environmentID, Name: "Secret DNS", ProviderID: "fixture-rrsets"}},
				users:       map[uuid.UUID]db.UserRecord{actorID: {ID: actorID, Email: "token-operator@example.test", DisplayName: "Token operator"}},
			}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			input := Input{EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(actorID), Action: target.action, ResourceType: target.kind, ResourceID: target.id, RequestID: uuid.NewString()}
			switch target.kind {
			case "environment":
				input.EnvironmentID = nil
			case "server":
				input.ServerID = nil
			}
			if _, err := writer.Start(t.Context(), input); err != nil {
				t.Fatal(err)
			}
			if event := store.events[0]; event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverID {
				t.Fatalf("snapshot lost canonical scope identifiers: %+v", event)
			}
			var details map[string]string
			if err := json.Unmarshal(store.events[0].Details, &details); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{"environment_name": "Production", "server_id": serverID.String(), "server_name": "Secret DNS", "server_provider": "fixture-rrsets", "actor_id": actorID.String(), "actor_name": "Token operator", "actor_email": "token-operator@example.test", "resource_name": target.name} {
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

func TestWriterFinalizationRetainsDeletedResourceAndActorSnapshots(t *testing.T) {
	accountID, actorID := uuid.New(), uuid.New()
	store := &memoryStore{
		users: map[uuid.UUID]db.UserRecord{
			actorID: {ID: actorID, DisplayName: "Operator", Email: "operator@example.test"},
		},
		accounts: map[uuid.UUID]db.ServiceAccountRecord{
			accountID: {ID: accountID, Name: "automation", Status: "active"},
		},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := writer.Start(t.Context(), Input{
		Actor: authz.User(actorID), Action: ActionGlobalServiceAccountDelete,
		ResourceType: "service_account", ResourceID: accountID.String(), RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(store.accounts, accountID)
	delete(store.users, actorID)
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{}); err != nil {
		t.Fatal(err)
	}
	event := eventFromRecord(store.events[0])
	if event.Status != StatusSucceeded || event.ActorID == nil || *event.ActorID != actorID || event.ResourceID != accountID.String() {
		t.Fatalf("finalized event lost its status or a historical identifier: %+v", event)
	}
	for key, want := range map[string]string{
		"actor_id": actorID.String(), "actor_name": "Operator", "actor_email": "operator@example.test",
		"service_account_id": accountID.String(), "service_account_name": "automation", "resource_name": "automation",
	} {
		if event.Details[key] != want {
			t.Fatalf("finalized snapshot %s = %q, want %q", key, event.Details[key], want)
		}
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
		EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(actorID),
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
	event, err := writer.Record(t.Context(), Input{
		Actor: authz.User(uuid.New()), Action: ActionEnvironmentGrantDelete, ResourceType: "grant", ResourceID: groupID.String(), RequestID: uuid.NewString(),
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
	tokenID, ownerID := uuid.New(), uuid.NewString()
	handle, err := writer.Start(t.Context(), Input{
		Actor: authz.User(uuid.New()), Action: ActionTokenCreate, ResourceType: "service_account_token", ResourceID: ownerID, RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{ResourceID: tokenID.String(), Details: map[string]string{"token_id": tokenID.String(), "token": "must-not-persist"}}); err != nil {
		t.Fatal(err)
	}
	event := store.events[0]
	if event.ResourceID == nil || *event.ResourceID != ownerID {
		t.Fatal("completion replaced the original service account identifier")
	}
	details := string(event.Details)
	if !strings.Contains(details, tokenID.String()) || strings.Contains(details, "must-not-persist") {
		t.Fatalf("details = %s, want only the token identifier", details)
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
	_, err = writer.Record(t.Context(), Input{
		Actor: authz.User(uuid.New()), Action: ActionTokenDelete, ResourceType: "service_account_token", ResourceID: tokenID.String(), RequestID: uuid.NewString(),
		Details: map[string]string{"service_account_id": accountID.String(), "token_id": tokenID.String()},
	}, StatusSucceeded, "")
	if err != nil {
		t.Fatalf("Record() error = %v", err)
	}
	if got := string(store.events[0].Details); !strings.Contains(got, `"service_account_id":"`+accountID.String()+`"`) || !strings.Contains(got, `"service_account_name":"automation"`) || !strings.Contains(got, `"token_id":"`+tokenID.String()+`"`) {
		t.Fatalf("details = %s, want token owner snapshot", got)
	}
}

func TestWriterRejectsUnknownActionsAndInvalidActors(t *testing.T) {
	writer, err := NewWriter(&memoryStore{})
	if err != nil {
		t.Fatal(err)
	}
	input := Input{Actor: authz.User(uuid.New()), Action: Action("not-a-policy"), ResourceType: "user", RequestID: uuid.NewString()}
	if _, err := writer.Record(t.Context(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("unknown action error = %v, want ErrInvalidEvent", err)
	}
	input.Action = ActionUserCreate
	input.Actor = authz.User(uuid.Nil)
	if _, err := writer.Record(t.Context(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("invalid actor error = %v, want ErrInvalidEvent", err)
	}
	input.Actor = authz.Principal{Kind: authz.PrincipalSystem, CredentialID: uuid.New()}
	if _, err := writer.Record(t.Context(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("credential without an owner error = %v, want ErrInvalidEvent", err)
	}
	input.Actor = authz.Principal{Kind: authz.PrincipalKind("unknown"), ID: uuid.New()}
	if _, err := writer.Record(t.Context(), input, StatusSucceeded, ""); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("unknown actor kind error = %v, want ErrInvalidEvent", err)
	}
}

func TestCredentialAuditRetainsOwnerAndCredentialReference(t *testing.T) {
	for _, actor := range []authz.Principal{authz.User(uuid.New()), authz.ServiceAccount(uuid.New())} {
		t.Run(string(actor.Kind), func(t *testing.T) {
			store := &memoryStore{}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			actor.CredentialID = uuid.New()
			handle, err := writer.Start(t.Context(), Input{
				Actor: actor, Action: ActionGroupUpdate, ResourceType: "group", RequestID: uuid.NewString(),
				Details: map[string]string{"credential_id": uuid.NewString()},
			})
			if err != nil {
				t.Fatal(err)
			}
			checkOwner := func() {
				t.Helper()
				event := store.events[0]
				var details map[string]string
				if err := json.Unmarshal(event.Details, &details); err != nil {
					t.Fatal(err)
				}
				if event.ActorID == nil || *event.ActorID != actor.ID || details["credential_id"] != actor.CredentialID.String() {
					t.Fatalf("%s audit lost the owner or credential reference", event.Status)
				}
			}
			checkOwner()
			if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{}); err != nil {
				t.Fatal(err)
			}
			checkOwner()
		})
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
					serverID:      {ID: serverID, EnvironmentID: environmentID, Name: "Primary DNS", ProviderID: "fixture-rrsets"},
					otherServerID: {ID: otherServerID, EnvironmentID: otherEnvironmentID, Name: "Private DNS", ProviderID: "fixture-rrsets"},
				},
			}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			event, err := writer.Record(t.Context(), Input{
				EnvironmentID: test.environmentID, ServerID: test.serverID, Actor: authz.User(uuid.New()),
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

func TestWriterUsesCharacterBoundsForDNSIdentifiers(t *testing.T) {
	store := &memoryStore{}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	limit := strings.Repeat("界", 255)
	input := Input{Actor: authz.User(uuid.New()), Action: ActionRRsetReplace, ResourceType: "rrset", ZoneID: limit, RRsetName: limit, RRsetType: "TXT", RequestID: uuid.NewString()}
	handle, err := writer.Start(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{limit + "界", string([]byte{0xff})} {
		badZone, badName := input, input
		badZone.ZoneID, badName.RRsetName = invalid, invalid
		for _, bad := range []Input{badZone, badName} {
			if _, err := writer.Start(ctx, bad); !errors.Is(err, ErrInvalidEvent) || len(store.events) != 1 {
				t.Fatalf("invalid DNS identifier reached storage: %v", err)
			}
		}
		if err := writer.Finalize(ctx, handle, StatusSucceeded, "", Completion{ZoneID: invalid}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("invalid completion zone: %v", err)
		}
	}
	if err := writer.Finalize(ctx, handle, StatusSucceeded, "", Completion{ZoneID: limit}); err != nil {
		t.Fatal(err)
	}
	event := store.events[0]
	if event.ZoneID == nil || *event.ZoneID != limit || event.RRsetName == nil || *event.RRsetName != limit {
		t.Fatal("audit lifecycle changed a valid multibyte DNS identifier")
	}
}
