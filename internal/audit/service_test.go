package audit

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type allowEnvironmentChecker struct {
	allowed bool
	paths   map[authz.Resource]authz.Relation
	pathErr error
}

func (allowEnvironmentChecker) AllowsBrowserPrincipal(context.Context, authz.Principal) bool {
	return true
}

func (c allowEnvironmentChecker) ResourceRole(_ context.Context, _ authz.Principal, _ authz.Resource, roles ...authz.Relation) (authz.Relation, error) {
	if c.allowed && len(roles) != 0 {
		return roles[0], nil
	}
	return "", nil
}

func (c allowEnvironmentChecker) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	return c.paths, c.pathErr
}

func testAuditService(t *testing.T, store QueryStore, checker allowEnvironmentChecker) *Service {
	t.Helper()
	authorizer, err := authz.NewRequestAuthorizer(checker.ResourceRole, checker.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer, checker.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestListResumesAfterLastReturnedEvent(t *testing.T) {
	when := time.Now().UTC().Truncate(time.Microsecond)
	environmentID := uuid.New()
	store := &auditQueryStub{}
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	store.events = []db.AuditEventRecord{
		{ID: uuid.MustParse("00000000-0000-4000-8000-000000000002"), EnvironmentID: &environmentID, CreatedAt: when},
		{ID: uuid.MustParse("00000000-0000-4000-8000-000000000001"), EnvironmentID: &environmentID, CreatedAt: when},
	}
	service := testAuditService(t, store, allowEnvironmentChecker{allowed: true})
	actor := authz.User(uuid.New())
	filter := Filter{Limit: 1, Query: strings.Repeat("界", 200), ZoneID: strings.Repeat("界", 255)}
	first, err := service.List(t.Context(), actor, environmentID, filter)
	if err != nil || len(first.Items) != 1 || first.Items[0].ID != store.events[0].ID || first.NextCursor == "" || store.lastFilter.Limit != 2 {
		t.Fatalf("first page = %#v, %v", first, err)
	}
	last := store.events[0]
	store.events = store.events[1:]
	filter.Limit, filter.Cursor = 0, first.NextCursor
	second, err := service.List(t.Context(), actor, environmentID, filter)
	if err != nil || len(second.Items) != 1 || second.Items[0].ID != store.events[0].ID || second.NextCursor != "" {
		t.Fatalf("second page = %#v, %v", second, err)
	}
	query := store.lastFilter
	if query.Query != filter.Query || query.ZoneID != filter.ZoneID {
		t.Fatalf("store query = %#v, want unchanged multibyte query and zone ID", query)
	}
	if query.EnvironmentID == nil || *query.EnvironmentID != environmentID || query.Limit != 21 || query.BeforeTime == nil || !query.BeforeTime.Equal(last.CreatedAt) || query.BeforeID == nil || *query.BeforeID != last.ID {
		t.Fatalf("next query = %+v, want the default page after the last visible event", query)
	}
}

func TestEnvironmentAuditRejectsInvalidScopeBeforeLoadingHistory(t *testing.T) {
	actor, id := authz.User(uuid.New()), uuid.New()
	for _, tc := range []struct {
		name       string
		permission allowEnvironmentChecker
		want       error
	}{
		{"no grant", allowEnvironmentChecker{}, authz.ErrForbidden},
		{"grant lookup failed", allowEnvironmentChecker{pathErr: authz.ErrAuthorizationStore}, authz.ErrAuthorizationStore},
		{"deleted environment with remaining grant", allowEnvironmentChecker{allowed: true}, authz.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &auditQueryStub{}
			service := testAuditService(t, store, tc.permission)
			_, events := service.List(t.Context(), actor, id, Filter{})
			_, choices := service.FilterChoices(t.Context(), actor, id, ChoiceFilter{Dimension: ChoiceActor})
			if !errors.Is(events, tc.want) || !errors.Is(choices, tc.want) || store.lastFilter != nil || store.lastChoiceFilter != nil {
				t.Fatalf("events = %v, choices = %v, queries = %+v/%+v, want %v before reading history", events, choices, store.lastFilter, store.lastChoiceFilter, tc.want)
			}
		})
	}
}

func TestAuditReadsCheckThePresentedCredentialBeforeQuerying(t *testing.T) {
	store := &auditQueryStub{}
	actor := authz.User(uuid.New())
	actor.CredentialID = uuid.New()
	checks := 0
	checker := func(_ context.Context, principal authz.Principal, resource authz.Resource, roles ...authz.Relation) (authz.Relation, error) {
		checks++
		if principal != actor || resource != authz.System() || len(roles) != 1 || roles[0] != authz.RelationAdmin {
			t.Fatal("audit authorization lost the credential identity or system scope")
		}
		return "", nil
	}
	load := func(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
		return db.APITokenRecord{ID: id, UserID: actor.ID, Grants: []db.CredentialGrant{}}, nil
	}
	authorizer, err := authz.NewRequestAuthorizer(checker, func(context.Context, authz.Principal) bool { return false }, load, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer, allowEnvironmentChecker{}.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	_, listErr := service.ListSystem(t.Context(), actor, Filter{})
	_, choiceErr := service.SystemFilterChoices(t.Context(), actor, ChoiceFilter{Dimension: ChoiceActor})
	if !errors.Is(listErr, authz.ErrForbidden) || !errors.Is(choiceErr, authz.ErrForbidden) || checks != 2 || store.lastFilter != nil || store.lastChoiceFilter != nil {
		t.Fatalf("denied reads reached storage or missed authorization: checks=%d events=%v choices=%v", checks, listErr, choiceErr)
	}
}

func TestListRejectsInvalidFiltersBeforeReadingStore(t *testing.T) {
	store := &auditQueryStub{}
	service := testAuditService(t, store, allowEnvironmentChecker{allowed: true})
	if _, err := service.ListSystem(t.Context(), authz.User(uuid.New()), Filter{Cursor: "invalid"}); !errors.Is(err, ErrInvalidCursor) || store.lastFilter != nil {
		t.Fatal("invalid cursor did not stop the query", err)
	}
	id, now := uuid.New(), time.Now()
	for name, filter := range map[string]Filter{
		"action":             {Action: "user.create\x00"},
		"resource type":      {ResourceType: "user\r"},
		"blank query":        {Query: "  "},
		"invalid actor":      {ActorID: &id},
		"unknown actor kind": {ActorKind: "robot"},
		"system with UUID":   {ActorKind: "system", ActorID: &id},
		"invalid date range": {CreatedAfter: &now, CreatedBefore: &now},
		"large limit":        {Limit: 101},
		"invalid status":     {Status: "unknown"},
		"long query":         {Query: strings.Repeat("界", 201)},
		"invalid utf8":       {Query: string([]byte{0xff})},
		"zone id":            {ZoneID: "zone\n"},
		"long zone":          {ZoneID: strings.Repeat("界", 256)},
		"invalid zone utf8":  {ZoneID: string([]byte{0xff})},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := service.ListSystem(t.Context(), authz.User(uuid.New()), filter)
			if !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("ListSystem() error = %v, want ErrInvalidEvent", err)
			}
			if store.lastFilter != nil {
				t.Fatal("invalid filter reached the audit store")
			}
		})
	}
}

func TestListSuppressesMalformedErrorCode(t *testing.T) {
	malformed := "not an application code"
	store := &auditQueryStub{}
	store.events = []db.AuditEventRecord{{
		ID: uuid.New(), ActorKind: "user", Action: string(ActionUserCreate),
		ResourceType: "user", Status: string(StatusFailed), RequestID: uuid.NewString(),
		ErrorCode: &malformed, CreatedAt: time.Now().UTC(),
	}}
	service := testAuditService(t, store, allowEnvironmentChecker{allowed: true})
	page, err := service.ListSystem(t.Context(), authz.User(uuid.New()), Filter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ErrorCode != "" {
		t.Fatalf("audit page = %#v, want malformed error code omitted", page)
	}
}

func TestScopedEnvironmentHistoryRestrictsServersAndZonesAndDeniesDetachedGrants(t *testing.T) {
	environmentID, otherEnvironmentID := uuid.New(), uuid.New()
	serverWhole, serverScoped, serverDetached, serverOther := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	store := &auditQueryStub{}
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	store.servers = map[uuid.UUID]db.ServerRecord{
		serverWhole:  {ID: serverWhole, EnvironmentID: environmentID},
		serverScoped: {ID: serverScoped, EnvironmentID: environmentID},
		serverOther:  {ID: serverOther, EnvironmentID: otherEnvironmentID},
	}
	checker := allowEnvironmentChecker{
		allowed: false,
		paths: map[authz.Resource]authz.Relation{
			authz.Server(environmentID, serverWhole):                                                       authz.RelationViewer,
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverWhole, ZoneID: "redundant.test."}):  authz.RelationViewer,
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverScoped, ZoneID: "allowed.test."}):   authz.RelationViewer,
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverDetached, ZoneID: "removed.test."}): authz.RelationViewer,
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverOther, ZoneID: "foreign.test."}):    authz.RelationViewer,
		},
	}
	service := testAuditService(t, store, checker)
	actor := authz.User(uuid.New())
	if _, err := service.List(t.Context(), actor, environmentID, Filter{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	want := db.EnvironmentTargets{serverWhole: nil, serverScoped: {"allowed.test.": true}}
	if store.lastFilter == nil || !reflect.DeepEqual(store.lastFilter.Scope, want) {
		t.Fatalf("audit filter = %+v, want only current grants", store.lastFilter)
	}
	if _, err := service.FilterChoices(t.Context(), actor, environmentID, ChoiceFilter{Dimension: ChoiceServer}); err != nil {
		t.Fatal(err)
	}
	if store.lastChoiceFilter == nil || !reflect.DeepEqual(store.lastChoiceFilter.Filter.Scope, want) {
		t.Fatalf("scoped choice filter = %+v", store.lastChoiceFilter)
	}

	if _, err := service.ListServer(t.Context(), actor, environmentID, serverScoped, Filter{Limit: 10}); err != nil {
		t.Fatalf("ListServer(serverScoped) error = %v", err)
	}
	if query := store.lastFilter; query == nil || query.ServerID == nil || *query.ServerID != serverScoped {
		t.Fatalf("server history query = %+v, want the authorized server", query)
	}
	store.lastFilter = nil
	for _, id := range []uuid.UUID{uuid.New(), serverDetached} {
		if _, err := service.ListServer(t.Context(), actor, environmentID, id, Filter{Limit: 10}); !errors.Is(err, authz.ErrForbidden) || store.lastFilter != nil {
			t.Fatalf("ListServer(%v) = %v, query = %+v, want forbidden without a read", id, err, store.lastFilter)
		}
	}

	// If every granted server was detached, the principal must be denied before reading events.
	detachedStore := &auditQueryStub{}
	detachedStore.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	detachedChecker := allowEnvironmentChecker{
		allowed: false,
		paths: map[authz.Resource]authz.Relation{
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: serverDetached, ZoneID: "removed.test."}): authz.RelationViewer,
		},
	}
	detachedService := testAuditService(t, detachedStore, detachedChecker)
	if _, err := detachedService.List(t.Context(), actor, environmentID, Filter{Limit: 10}); !errors.Is(err, authz.ErrForbidden) || detachedStore.lastFilter != nil {
		t.Fatalf("detached scope list = %v, query = %+v, want forbidden without a read", err, detachedStore.lastFilter)
	}
}

type auditQueryStub struct {
	memoryStore
	lastFilter       *db.AuditEventFilter
	choices          []db.AuditFilterChoiceRecord
	lastChoiceFilter *db.AuditFilterChoiceFilter
}

func (s *auditQueryStub) ListAuditFilterChoices(_ context.Context, filter db.AuditFilterChoiceFilter) ([]db.AuditFilterChoiceRecord, error) {
	s.lastChoiceFilter = &filter
	return s.choices, nil
}

func (s *auditQueryStub) ListAuditEvents(_ context.Context, filter db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	s.lastFilter = &filter
	return s.events, nil
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (c allowEnvironmentChecker) PrincipalEligibleForRetention(ctx context.Context, p authz.Principal) (bool, error) {
	return c.AllowsBrowserPrincipal(ctx, p), nil
}
