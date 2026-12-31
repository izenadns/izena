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
	"github.com/izenadns/izena/internal/dbtest"
)

type memoryStore struct {
	events           []db.AuditEventRecord
	environment      map[uuid.UUID]db.EnvironmentRecord
	parents          map[db.ParentRef]db.AuditParent
	users            map[uuid.UUID]db.UserRecord
	accounts         map[uuid.UUID]db.ServiceAccountRecord
	groups           map[uuid.UUID]db.GroupRecord
	environmentReads int
	parentReads      int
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

func (s *memoryStore) ResourceParents(_ context.Context, ids []db.ParentRef) (map[db.ParentRef]uuid.UUID, error) {
	parents := make(map[db.ParentRef]uuid.UUID, len(ids))
	for _, id := range ids {
		if record, ok := s.parents[id]; ok {
			parents[id] = record.EnvironmentID
		}
	}
	return parents, nil
}

func (s *memoryStore) AuditParent(_ context.Context, parent db.ParentRef) (db.AuditParent, error) {
	s.parentReads++
	return s.parents[parent], nil
}

func testParent() db.ParentRef { return db.ParentRef{Kind: "fixture", ID: uuid.New()} }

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
	return dbtest.FinalizeAuditEvent(s.events, id, finalization)
}

func TestWriterFiltersMetadataOnStartAndCompletion(t *testing.T) {
	environmentID, parent := uuid.New(), testParent()
	store := &memoryStore{
		environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}},
		parents:     map[db.ParentRef]db.AuditParent{parent: {EnvironmentID: environmentID}},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatalf("NewWriter() error = %v", err)
	}
	requestID := uuid.NewString()
	handle, err := writer.Start(t.Context(), Input{
		EnvironmentID: &environmentID, Parent: &parent, Actor: authz.User(uuid.New()), Action: ActionEnvironmentGrantCreate,
		ResourceType: "item", ResourceID: "example", RequestID: requestID,
		Details: map[string]string{"item_name": "token.example.", "display_name": "Password operations", "password": "excluded", "api_key": "excluded", "client_secret": "excluded", "request_body": "excluded", "operation": "excluded", "outcome": "started"},
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if len(store.events) != 1 || store.events[0].ID != handle.ID || store.events[0].RequestID != requestID ||
		store.events[0].Status != string(StatusStarted) || store.events[0].CompletedAt != nil {
		t.Fatal("start did not persist a single correlated pending event")
	}
	if handle.ID.Version() != 7 {
		t.Fatalf("audit event ID version = %d, want 7", handle.ID.Version())
	}
	var started map[string]string
	if err := json.Unmarshal(store.events[0].Details, &started); err != nil {
		t.Fatal(err)
	}
	if started["item_name"] != "token.example." || started["parent_id"] != parent.ID.String() ||
		started["display_name"] != "Password operations" || strings.Contains(string(store.events[0].Details), "excluded") {
		t.Fatalf("unexpected start metadata: %#v", started)
	}
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{Details: map[string]string{"outcome": "accepted", "display_name": "line\nbreak", "api_key": "excluded", "record_id": "excluded"}}); err != nil {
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
			"environment_name": name, "parent_name": "line\nbreak",
			"resource_name": strings.Repeat("x", 2049), "group_name": "line\nbreak", "actor_name": string([]byte{0xff}),
			"actor_email": "nul\x00@example.test", "display_name": name, "error_detail": "Group name is invalid", "error_code": "invalid_group",
		},
	}, StatusFailed, "invalid_group")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"resource_name", "parent_name", "group_name", "actor_name", "actor_email"} {
		if _, ok := event.Details[key]; ok {
			t.Errorf("retained invalid %s", key)
		}
	}
	if event.Details["environment_name"] != name || event.Details["display_name"] != name || event.Details["error_detail"] != "Group name is invalid" || event.Details["error_code"] != "invalid_group" {
		t.Fatal("lost valid Unicode name or application diagnostic")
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
		for _, value := range []Completion{{ResourceID: invalid}, {ItemID: invalid}} {
			input.ResourceID, input.ItemID = value.ResourceID, value.ItemID
			if _, err := writer.Start(ctx, input); !errors.Is(err, ErrInvalidEvent) || len(store.events) != 1 {
				t.Fatalf("invalid initial identifier reached storage: %v", err)
			}
			if err := writer.Finalize(ctx, handle, StatusSucceeded, "", value); !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("invalid completion identifier: %v", err)
			}
		}
	}
	if err := writer.Finalize(ctx, handle, StatusSucceeded, "", Completion{ResourceID: limit, ItemID: limit}); err != nil {
		t.Fatal(err)
	}
	if e := store.events[0]; e.ResourceID == nil || *e.ResourceID != limit || e.ItemID == nil || *e.ItemID != limit {
		t.Fatal("completion lost a valid multibyte identifier")
	}
	input.ResourceID, input.ItemID = limit, limit
	event, err := writer.Record(ctx, input, StatusSucceeded, "")
	if err != nil || event.ResourceID != limit || event.ItemID != limit {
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
	environmentID, parent, actorID := uuid.New(), testParent(), uuid.New()
	for _, target := range []struct {
		kind, id, name string
		action         Action
	}{
		{"item", "custom-id", "", ActionEnvironmentGrantUpdate},
		{"parent", parent.ID.String(), "Storage", ActionEnvironmentGrantUpdate},
		{"environment", environmentID.String(), "Production", ActionEnvironmentUpdate},
	} {
		t.Run(target.kind, func(t *testing.T) {
			store := &memoryStore{
				environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID, Name: "Production"}},
				parents:     map[db.ParentRef]db.AuditParent{parent: {EnvironmentID: environmentID, Name: "Storage"}},
				users:       map[uuid.UUID]db.UserRecord{actorID: {ID: actorID, Email: "token-operator@example.test", DisplayName: "Token operator"}},
			}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			input := Input{EnvironmentID: &environmentID, Parent: &parent, Actor: authz.User(actorID), Action: target.action, ResourceType: target.kind, ResourceID: target.id, RequestID: uuid.NewString()}
			if target.kind == "environment" {
				input.EnvironmentID = nil
			}
			if _, err := writer.Start(t.Context(), input); err != nil {
				t.Fatal(err)
			}
			if event := store.events[0]; event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.Parent == nil || *event.Parent != parent {
				t.Fatalf("snapshot lost canonical scope identifiers: %+v", event)
			}
			var details map[string]string
			if err := json.Unmarshal(store.events[0].Details, &details); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{"environment_name": "Production", "parent_id": parent.ID.String(), "parent_name": "Storage", "actor_id": actorID.String(), "actor_name": "Token operator", "actor_email": "token-operator@example.test", "resource_name": target.name} {
				if details[key] != want {
					t.Fatalf("snapshot %s = %q, want %q (all details: %#v)", key, details[key], want, details)
				}
			}
			if store.environmentReads != 1 || store.parentReads != 1 {
				t.Fatalf("snapshot lookups = %d environment, %d parent; want one of each", store.environmentReads, store.parentReads)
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
	environmentID, parent, actorID := uuid.New(), testParent(), uuid.New()
	store := &memoryStore{
		environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID, Name: "Production"}},
		parents:     map[db.ParentRef]db.AuditParent{parent: {EnvironmentID: environmentID, Name: "Storage"}},
		users:       map[uuid.UUID]db.UserRecord{actorID: {ID: actorID, DisplayName: "Operator", Email: "operator@example.test"}},
	}
	writer, err := NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := writer.Start(t.Context(), Input{
		EnvironmentID: &environmentID, Parent: &parent, Actor: authz.User(actorID),
		Action: ActionEnvironmentGrantDelete, ResourceType: "parent", ResourceID: parent.ID.String(), RequestID: uuid.NewString(),
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(store.environment, environmentID)
	delete(store.parents, parent)
	delete(store.users, actorID)
	if err := writer.Finalize(t.Context(), handle, StatusSucceeded, "", Completion{}); err != nil {
		t.Fatal(err)
	}
	event := eventFromRecord(store.events[0])
	if event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.Parent == nil || *event.Parent != parent || event.ActorID == nil || *event.ActorID != actorID || event.ResourceID != parent.ID.String() {
		t.Fatalf("finalized event lost a historical identifier: %+v", event)
	}
	for key, want := range map[string]string{
		"environment_id": environmentID.String(), "environment_name": "Production",
		"parent_id": parent.ID.String(), "parent_name": "Storage", "resource_name": "Storage",
		"actor_id": actorID.String(), "actor_name": "Operator", "actor_email": "operator@example.test",
	} {
		if event.Details[key] != want {
			t.Fatalf("finalized snapshot %s = %q, want %q", key, event.Details[key], want)
		}
	}
	if store.environmentReads != 1 || store.parentReads != 1 {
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
	parent, missing, other := testParent(), testParent(), testParent()
	for _, test := range []struct {
		name          string
		environmentID *uuid.UUID
		parent        db.ParentRef
		wantSnapshot  bool
	}{
		{"valid", &environmentID, parent, true},
		{"missing environment", &missingEnvironmentID, parent, false},
		{"missing parent", &environmentID, missing, false},
		{"cross environment", &environmentID, other, false},
		{"other kind", &environmentID, db.ParentRef{Kind: "other", ID: parent.ID}, false},
		{"global resource", nil, parent, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &memoryStore{
				environment: map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID, Name: "Production"}},
				parents: map[db.ParentRef]db.AuditParent{
					parent: {EnvironmentID: environmentID, Name: "Public", Detail: "visible"},
					other:  {EnvironmentID: otherEnvironmentID, Name: "Private", Detail: "hidden"},
				},
			}
			writer, err := NewWriter(store)
			if err != nil {
				t.Fatal(err)
			}
			event, err := writer.Record(t.Context(), Input{
				EnvironmentID: test.environmentID, Parent: &test.parent, Actor: authz.User(uuid.New()),
				Action: ActionEnvironmentGrantUpdate, ResourceType: "parent", ResourceID: test.parent.ID.String(), RequestID: uuid.NewString(),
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
			if event.Parent == nil || *event.Parent != test.parent || event.Details["parent_id"] != test.parent.ID.String() || event.Details["parent_kind"] != test.parent.Kind {
				t.Fatalf("parent reference = %v, details = %#v; want %v", event.Parent, event.Details, test.parent)
			}
			for _, key := range append([]string{"parent_name"}, parentDetailFields...) {
				if (event.Details[key] != "") != test.wantSnapshot {
					t.Fatalf("parent snapshot %s = %q, want present %v", key, event.Details[key], test.wantSnapshot)
				}
			}
			if !test.wantSnapshot && event.Details["resource_name"] != "" {
				t.Fatalf("resource name = %q; want no out-of-scope parent metadata", event.Details["resource_name"])
			}
		})
	}
}
