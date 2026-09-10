package audit

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func choiceService(t *testing.T, store *orderedAuditStore, checker authz.RelationshipChecker) *Service {
	t.Helper()
	authorizer, err := authz.NewRequestAuthorizer(checker, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestFilterChoicesUseIndependentStableValueCursor(t *testing.T) {
	store := &orderedAuditStore{choices: []db.AuditFilterChoiceRecord{
		{Value: "rrset.delete"}, {Value: "rrset.replace"}, {Value: "zone.create"},
	}}
	service := choiceService(t, store, allowEnvironmentChecker{allowed: true})
	environmentID, serverID := uuid.New(), uuid.New()
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	filter := ChoiceFilter{Dimension: ChoiceAction, Limit: 1,
		Filter: Filter{ServerID: &serverID, Action: "rrset.replace", Query: "  example  ", Cursor: "event pagination is ignored", Limit: 20}}
	first, err := service.FilterChoices(t.Context(), authz.User(uuid.NewString()), environmentID, filter)
	if err != nil || len(first.Items) != 1 || first.Items[0].Value != "rrset.delete" || first.NextCursor == "" {
		t.Fatalf("first choice page=%+v err=%v", first, err)
	}
	query := store.lastChoiceFilter
	if query.Limit != 2 || query.Filter.Query != "example" || query.Filter.Action != "rrset.replace" || query.Filter.EnvironmentID == nil || *query.Filter.EnvironmentID != environmentID || query.Filter.ServerID == nil || *query.Filter.ServerID != serverID || query.Filter.BeforeID != nil || query.Filter.BeforeTime != nil {
		t.Fatalf("incorrect contextual choice query: %+v", query)
	}
	filter.Cursor = first.NextCursor
	second, err := service.FilterChoices(t.Context(), authz.User(uuid.NewString()), environmentID, filter)
	if err != nil || len(second.Items) != 1 || second.Items[0].Value != "rrset.replace" || second.NextCursor == "" {
		t.Fatalf("second choice page=%+v err=%v", second, err)
	}
	filter.Cursor = second.NextCursor
	last, err := service.FilterChoices(t.Context(), authz.User(uuid.NewString()), environmentID, filter)
	if err != nil || len(last.Items) != 1 || last.Items[0].Value != "zone.create" || last.NextCursor != "" {
		t.Fatalf("terminal choice page=%+v err=%v", last, err)
	}
}

func TestFilterChoiceValidationRejectsBeforeStoreRead(t *testing.T) {
	id := uuid.New()
	invalidJSON := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	for name, filter := range map[string]ChoiceFilter{
		"unknown dimension":      {Dimension: "unknown"},
		"negative limit":         {Dimension: ChoiceActor, Limit: -1},
		"large limit":            {Dimension: ChoiceActor, Limit: 101},
		"unknown actor kind":     {Dimension: ChoiceActor, Filter: Filter{ActorKind: "robot"}},
		"system with UUID":       {Dimension: ChoiceActor, Filter: Filter{ActorKind: "system", ActorID: &id}},
		"UUID without kind":      {Dimension: ChoiceActor, Filter: Filter{ActorID: &id}},
		"zero server filter":     {Dimension: ChoiceServer, Filter: Filter{ServerID: new(uuid.UUID)}},
		"unknown status":         {Dimension: ChoiceStatus, Filter: Filter{Status: "complete"}},
		"malformed cursor":       {Dimension: ChoiceActor, Cursor: "!notbase64"},
		"event cursor":           {Dimension: ChoiceActor, Cursor: EncodeCursor(time.Now(), id)},
		"other dimension cursor": {Dimension: ChoiceActor, Cursor: encodeChoiceCursor(ChoiceAction, "zone.create")},
		"invalid actor cursor":   {Dimension: ChoiceActor, Cursor: invalidJSON(`{"dimension":"actor","value":"user:not-a-uuid"}`)},
		"extra cursor keys":      {Dimension: ChoiceStatus, Cursor: invalidJSON(`{"dimension":"status","value":"failed","extra":true}`)},
		"trailing cursor JSON":   {Dimension: ChoiceStatus, Cursor: invalidJSON(`{"dimension":"status","value":"failed"}{}`)},
	} {
		t.Run(name, func(t *testing.T) {
			store := &orderedAuditStore{}
			environmentID := uuid.New()
			store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
			service := choiceService(t, store, allowEnvironmentChecker{allowed: true})
			_, err := service.FilterChoices(t.Context(), authz.User(uuid.NewString()), environmentID, filter)
			if (!errors.Is(err, ErrInvalidEvent) && !errors.Is(err, ErrInvalidCursor)) || store.choiceReads != 0 {
				t.Fatalf("invalid choice filter err=%v reads=%d", err, store.choiceReads)
			}
		})
	}
}

type recordingChoiceChecker struct {
	principal authz.Principal
	resource  authz.Resource
	allowed   bool
	err       error
}

func (c *recordingChoiceChecker) Check(_ context.Context, principal authz.Principal, _ authz.Relation, resource authz.Resource) (bool, error) {
	c.principal, c.resource = principal, resource
	return c.allowed, c.err
}

func TestChoiceAuthorizationMatchesListAndPreservesCredentialCeiling(t *testing.T) {
	for _, system := range []bool{false, true} {
		for _, allowed := range []bool{false, true} {
			store := &orderedAuditStore{}
			checker := &recordingChoiceChecker{allowed: allowed}
			userID, tokenID := uuid.New(), uuid.New()
			load := func(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
				return db.APITokenRecord{ID: id, UserID: userID, Grants: []byte("[]")}, nil
			}
			authorizer, err := authz.NewRequestAuthorizer(checker, allowEnvironmentChecker{}, load, nil)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewService(store, authorizer)
			if err != nil {
				t.Fatal(err)
			}
			principal := authz.User(userID.String())
			principal.CredentialID = tokenID.String()
			environmentID := uuid.New()
			store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
			if system {
				_, err = service.SystemFilterChoices(t.Context(), principal, ChoiceFilter{Dimension: ChoiceActor})
			} else {
				_, err = service.FilterChoices(t.Context(), principal, environmentID, ChoiceFilter{Dimension: ChoiceActor})
			}
			if checker.principal != principal || (system && checker.resource != authz.System("global")) || (!system && checker.resource != authz.Environment(environmentID.String())) {
				t.Fatal("choice authorization changed the principal credential or resource scope")
			}
			if !allowed && (!errors.Is(err, authz.ErrForbidden) || store.choiceReads != 0) || allowed && (err != nil || store.choiceReads != 1) {
				t.Fatalf("allowed=%v system=%v err=%v reads=%d", allowed, system, err, store.choiceReads)
			}
			if allowed && system && store.lastChoiceFilter.Filter.EnvironmentID != nil {
				t.Fatal("global choice query unexpectedly scoped to one environment")
			}
		}
	}
	store := &orderedAuditStore{}
	service := choiceService(t, store, &recordingChoiceChecker{err: errors.New("authorization unavailable")})
	if _, err := service.FilterChoices(t.Context(), authz.User(uuid.NewString()), uuid.New(), ChoiceFilter{Dimension: ChoiceActor}); !errors.Is(err, authz.ErrAuthorizationUnavailable) || store.choiceReads != 0 {
		t.Fatal("authorization outage did not fail closed")
	}
}

func TestChoiceLabelsPreserveNamesWithinDisplayBounds(t *testing.T) {
	for _, sample := range []struct {
		dimension ChoiceDimension
		row       db.AuditFilterChoiceRecord
		want      string
	}{
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "system"}, "System"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: "Historical name", Email: "old@example.test"}, "Historical name (old@example.test)"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: "Token operations", Email: "secrets@example.test"}, "Token operations (secrets@example.test)"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: "line\nbreak", Email: "old@example.test"}, "old@example.test"},
		{ChoiceServer, db.AuditFilterChoiceRecord{Value: "server-id", Name: "Detached primary"}, "Detached primary"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: " \t "}, "user:id"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: strings.Repeat("n", 512), Email: strings.Repeat("e", 512)}, strings.Repeat("n", 512)},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: strings.Repeat("界", 200), Email: "old@example.test"}, strings.Repeat("界", 200) + " (old@example.test)"},
		{ChoiceActor, db.AuditFilterChoiceRecord{Value: "user:id", Name: strings.Repeat("🟢", 200), Email: strings.Repeat("e", 250) + "@example.test"}, strings.Repeat("🟢", 200) + " (" + strings.Repeat("e", 250) + "@example.test)"},
		{ChoiceStatus, db.AuditFilterChoiceRecord{Value: "failed"}, "Failed"},
	} {
		if got := filterChoiceLabel(sample.dimension, sample.row); got != sample.want || utf8.RuneCountInString(got) > 1024 {
			t.Fatalf("choice label=%q want=%q", got, sample.want)
		}
	}
}

func (c *recordingChoiceChecker) CheckZone(ctx context.Context, principal authz.Principal, relation authz.Relation, _ string, target authz.ZoneTarget) (bool, error) {
	return c.Check(ctx, principal, relation, authz.Server(target.ServerID))
}

func (c *recordingChoiceChecker) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
}
