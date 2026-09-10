package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type allowEnvironmentChecker struct {
	allowed bool
}

func (allowEnvironmentChecker) PrincipalEnabled(context.Context, authz.Principal) (bool, error) {
	return true, nil
}

func (c allowEnvironmentChecker) Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error) {
	return c.allowed, nil
}

func TestListUsesStableCursorWithoutDuplicates(t *testing.T) {
	environmentID := uuid.New()
	now := time.Now().UTC()
	store := &orderedAuditStore{events: []db.AuditEventRecord{
		{ID: uuid.New(), EnvironmentID: &environmentID, ActorKind: "user", Action: string(ActionEnvironmentCreate), ResourceType: "environment", Status: "succeeded", RequestID: uuid.NewString(), CreatedAt: now},
		{ID: uuid.New(), EnvironmentID: &environmentID, ActorKind: "user", Action: string(ActionEnvironmentUpdate), ResourceType: "environment", Status: "succeeded", RequestID: uuid.NewString(), CreatedAt: now.Add(-time.Second)},
	}}
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: true}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.List(context.Background(), authz.User(uuid.NewString()), environmentID, Filter{Limit: 1})
	if err != nil || len(first.Items) != 1 || first.NextCursor == "" {
		t.Fatalf("first page = %#v, %v", first, err)
	}
	second, err := service.List(context.Background(), authz.User(uuid.NewString()), environmentID, Filter{Limit: 1, Cursor: first.NextCursor})
	if err != nil || len(second.Items) != 1 || second.Items[0].ID == first.Items[0].ID || second.NextCursor != "" {
		t.Fatalf("second page = %#v, %v", second, err)
	}
}

func TestListPassesBoundedSearchToStore(t *testing.T) {
	environmentID := uuid.New()
	store := &orderedAuditStore{}
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: true}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.List(context.Background(), authz.User(uuid.NewString()), environmentID, Filter{Limit: 10, Query: strings.Repeat("界", 200), ZoneID: strings.Repeat("界", 255)}); err != nil {
		t.Fatal(err)
	}
	if store.lastFilter == nil || store.lastFilter.Query != strings.Repeat("界", 200) || store.lastFilter.ZoneID != strings.Repeat("界", 255) {
		t.Fatalf("store query = %#v, want unchanged multibyte query and zone ID", store.lastFilter)
	}
}

func TestListDeniesCrossEnvironmentBeforeReadingEvents(t *testing.T) {
	store := &orderedAuditStore{events: []db.AuditEventRecord{{ID: uuid.New()}}}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: false}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.List(context.Background(), authz.User(uuid.NewString()), uuid.New(), Filter{Limit: 10})
	if !errors.Is(err, authz.ErrForbidden) || store.reads != 0 {
		t.Fatalf("cross-environment list = %v, store reads = %d", err, store.reads)
	}
}

func TestListSystemRequiresSystemAuthorizationAndUsesGlobalFilter(t *testing.T) {
	store := &orderedAuditStore{events: []db.AuditEventRecord{{ID: uuid.New()}, {ID: uuid.New()}}}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: true}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.ListSystem(context.Background(), authz.User(uuid.NewString()), Filter{Limit: 10})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("system page = %#v, %v; want both events", page, err)
	}
	if store.lastFilter == nil || store.lastFilter.EnvironmentID != nil {
		t.Fatalf("system filter = %#v, want no environment restriction", store.lastFilter)
	}

	deniedStore := &orderedAuditStore{events: store.events}
	deniedAuthorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: false}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	deniedService, err := NewService(deniedStore, deniedAuthorizer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deniedService.ListSystem(context.Background(), authz.User(uuid.NewString()), Filter{Limit: 10}); !errors.Is(err, authz.ErrForbidden) || deniedStore.reads != 0 {
		t.Fatalf("denied system list = %v, store reads = %d; want forbidden before read", err, deniedStore.reads)
	}
}

func TestListRejectsInvalidFiltersBeforeReadingStore(t *testing.T) {
	store := &orderedAuditStore{}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: true}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	for name, filter := range map[string]Filter{
		"action":        {Action: "environment.create\x00"},
		"resource type": {ResourceType: "environment\r"},
		"zone id":       {ZoneID: "zone\n"},
		"long zone":     {ZoneID: strings.Repeat("界", 256)},
		"long query":    {Query: strings.Repeat("界", 201)},
		"invalid utf8":  {ZoneID: string([]byte{0xff})},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := service.ListSystem(context.Background(), authz.User(uuid.NewString()), filter)
			if !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("ListSystem() error = %v, want ErrInvalidEvent", err)
			}
			if store.reads != 0 {
				t.Fatalf("store reads = %d, want no reads for invalid filter", store.reads)
			}
		})
	}
}

func TestListSuppressesMalformedErrorCode(t *testing.T) {
	environmentID := uuid.New()
	malformed := "not an application code"
	store := &orderedAuditStore{events: []db.AuditEventRecord{{
		ID: uuid.New(), EnvironmentID: &environmentID, ActorKind: "user", Action: string(ActionEnvironmentCreate),
		ResourceType: "environment", Status: string(StatusSucceeded), RequestID: uuid.NewString(),
		ErrorCode: &malformed, CreatedAt: time.Now().UTC(),
	}}}
	store.environment = map[uuid.UUID]db.EnvironmentRecord{environmentID: {ID: environmentID}}
	authorizer, err := authz.NewRequestAuthorizer(allowEnvironmentChecker{allowed: true}, allowEnvironmentChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.List(context.Background(), authz.User(uuid.NewString()), environmentID, Filter{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].ErrorCode != "" {
		t.Fatalf("audit page = %#v, want malformed error code omitted", page)
	}
}

type orderedAuditStore struct {
	memoryStore
	events           []db.AuditEventRecord
	reads            int
	lastFilter       *db.AuditEventFilter
	choices          []db.AuditFilterChoiceRecord
	choiceReads      int
	lastChoiceFilter *db.AuditFilterChoiceFilter
	choiceError      error
}

func (s *orderedAuditStore) ListAuditFilterChoices(_ context.Context, filter db.AuditFilterChoiceFilter) ([]db.AuditFilterChoiceRecord, error) {
	s.choiceReads++
	s.lastChoiceFilter = &filter
	if s.choiceError != nil {
		return nil, s.choiceError
	}
	result := make([]db.AuditFilterChoiceRecord, 0, len(s.choices))
	for _, choice := range s.choices {
		if choice.Value > filter.AfterValue {
			result = append(result, choice)
		}
		if len(result) == filter.Limit {
			break
		}
	}
	return result, nil
}

func (s *orderedAuditStore) ListAuditEvents(_ context.Context, filter db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	s.reads++
	s.lastFilter = &filter
	result := s.events
	if filter.BeforeTime != nil {
		filtered := make([]db.AuditEventRecord, 0, len(result))
		for _, event := range result {
			if event.CreatedAt.Before(*filter.BeforeTime) || (event.CreatedAt.Equal(*filter.BeforeTime) && filter.BeforeID != nil && event.ID != *filter.BeforeID) {
				filtered = append(filtered, event)
			}
		}
		result = filtered
	}
	if filter.Limit < len(result) {
		return result[:filter.Limit], nil
	}
	return result, nil
}

func (c allowEnvironmentChecker) CheckZone(context.Context, authz.Principal, authz.Relation, string, authz.ZoneTarget) (bool, error) {
	return c.allowed, nil
}

func unavailableTestCredential(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (c allowEnvironmentChecker) PrincipalEligibleForRetention(ctx context.Context, p authz.Principal) (bool, error) {
	return c.PrincipalEnabled(ctx, p)
}

func (c allowEnvironmentChecker) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
}
