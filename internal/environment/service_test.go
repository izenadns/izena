package environment

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type environmentTestStore struct {
	values               map[uuid.UUID]db.EnvironmentRecord
	hasServers           map[uuid.UUID]bool
	beforeCreate         func(db.EnvironmentRecord) error
	listCalls            int
	deleteFailAfterWrite bool
	deleteErr            error
}

func (s *environmentTestStore) CountEnvironments(context.Context) (int64, error) {
	return int64(len(s.values)), nil
}
func (s *environmentTestStore) CreateEnvironment(_ context.Context, value db.EnvironmentRecord) (db.EnvironmentRecord, error) {
	if s.beforeCreate != nil {
		if err := s.beforeCreate(value); err != nil {
			return db.EnvironmentRecord{}, err
		}
	}
	s.values[value.ID] = value
	return value, nil
}
func (s *environmentTestStore) EnvironmentByID(ctx context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	value, ok := s.values[id]
	if !ok {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	return value, nil
}
func (s *environmentTestStore) ListEnvironments(_ context.Context, search string, allowedIDs []uuid.UUID, limit, offset int) ([]db.EnvironmentRecord, int64, error) {
	s.listCalls++
	values := make([]db.EnvironmentRecord, 0, len(s.values))
	for _, value := range s.values {
		if (allowedIDs == nil || slices.Contains(allowedIDs, value.ID)) && strings.Contains(strings.ToLower(value.Name), strings.ToLower(search)) {
			values = append(values, value)
		}
	}
	sort.Slice(values, func(i, j int) bool { return values[i].ID.String() < values[j].ID.String() })
	if offset >= len(values) {
		return []db.EnvironmentRecord{}, int64(len(values)), nil
	}
	end := offset + limit
	if end > len(values) {
		end = len(values)
	}
	return values[offset:end], int64(len(values)), nil
}
func (s *environmentTestStore) UpdateEnvironment(_ context.Context, value db.EnvironmentRecord) (db.EnvironmentRecord, error) {
	current, ok := s.values[value.ID]
	if !ok {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	current.Name, current.UpdatedAt = value.Name, value.UpdatedAt
	s.values[value.ID] = current
	return current, nil
}
func (s *environmentTestStore) DeleteEnvironment(_ context.Context, id uuid.UUID) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.values, id)
	if s.deleteFailAfterWrite {
		s.deleteFailAfterWrite = false
		return errors.New("environment delete committed before failure")
	}
	return nil
}
func (s *environmentTestStore) EnvironmentHasServers(_ context.Context, id uuid.UUID) (bool, error) {
	return s.hasServers[id], nil
}

type environmentTestRelationships struct {
	values               []authz.Relationship
	roles                map[string]authz.Relation
	scoped               []authz.ScopedRole
	fail                 bool
	deleteFailAfterWrite bool
}

func (r *environmentTestRelationships) ListPrincipalScopedGrants(context.Context, authz.Principal, string) ([]authz.ScopedRole, error) {
	return r.scoped, nil
}

func (r *environmentTestRelationships) VisibleEnvironmentIDs(context.Context, authz.Principal) ([]string, error) {
	if r.fail {
		return nil, authz.ErrAuthorizationStore
	}
	visible := make(map[string]bool)
	for id := range r.roles {
		visible[id] = true
	}
	for _, grant := range r.scoped {
		visible[grant.EnvironmentID] = true
	}
	ids := make([]string, 0, len(visible))
	for id := range visible {
		ids = append(ids, id)
	}
	return ids, nil
}

func (r *environmentTestRelationships) EnvironmentRoles(_ context.Context, _ authz.Principal, ids []string) (map[string]authz.Relation, error) {
	if r.fail {
		return nil, authz.ErrAuthorizationStore
	}
	roles := make(map[string]authz.Relation)
	for _, id := range ids {
		if role, ok := r.roles[id]; ok {
			roles[id] = role
		}
	}
	return roles, nil
}

func (r *environmentTestRelationships) Ensure(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	if r.fail {
		return errors.New("authorization write failed")
	}
	r.values = append(r.values, authz.Relationship{Principal: principal, Relation: relation, Resource: resource})
	return nil
}
func (r *environmentTestRelationships) Delete(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	if r.fail {
		return errors.New("authorization write failed")
	}
	for index, value := range r.values {
		if value.Principal == principal && value.Relation == relation && value.Resource == resource {
			r.values = append(r.values[:index], r.values[index+1:]...)
			break
		}
	}
	if r.deleteFailAfterWrite {
		r.deleteFailAfterWrite = false
		return errors.New("authorization delete committed before failure")
	}
	return nil
}
func (r *environmentTestRelationships) ListEnvironmentMemberships(_ context.Context, environmentID string) ([]authz.Relationship, error) {
	result := make([]authz.Relationship, 0)
	for _, value := range r.values {
		if value.Resource == authz.Environment(environmentID) {
			result = append(result, value)
		}
	}
	return result, nil
}

type environmentTestChecker struct{}

type deniedEnvironmentTestChecker struct{ environmentTestChecker }

func (deniedEnvironmentTestChecker) Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error) {
	return false, nil
}

func TestEnvironmentGetIncludesScopedAncestorsWithoutBroadRole(t *testing.T) {
	for _, zoneID := range []string{"", "selected.example."} {
		t.Run("zone="+zoneID, func(t *testing.T) {
			id, hiddenID := uuid.New(), uuid.New()
			store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
				id: {ID: id, Name: "Visible ancestor"}, hiddenID: {ID: hiddenID, Name: "Hidden"},
			}}
			relationships := &environmentTestRelationships{scoped: []authz.ScopedRole{{EnvironmentID: id.String(), ServerID: uuid.NewString(), ZoneID: zoneID, Relation: authz.RelationOperator}}}
			authorizer, err := authz.NewRequestAuthorizer(&deniedEnvironmentTestChecker{}, &environmentPrincipalStatus{enabled: true}, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{})
			if err != nil {
				t.Fatal(err)
			}
			actor := authz.User("reader")
			value, err := service.Get(t.Context(), actor, id)
			if err != nil || value.ID != id || value.Role != "" {
				t.Fatalf("Get(scoped ancestor) = %+v, %v; want visible without a broad role", value, err)
			}
			if _, err := service.Get(t.Context(), actor, hiddenID); !errors.Is(err, authz.ErrNotFound) {
				t.Fatalf("Get(unrelated environment) = %v; want hidden", err)
			}
			relationships.scoped = nil
			if _, err := service.Get(t.Context(), actor, id); !errors.Is(err, authz.ErrNotFound) {
				t.Fatalf("Get(revoked ancestor) = %v; want hidden", err)
			}
		})
	}
}

type globalEnvironmentTestRelationships struct{ *environmentTestRelationships }

func (globalEnvironmentTestRelationships) VisibleEnvironmentIDs(context.Context, authz.Principal) ([]string, error) {
	return nil, nil
}

func (globalEnvironmentTestRelationships) EnvironmentRoles(_ context.Context, _ authz.Principal, ids []string) (map[string]authz.Relation, error) {
	roles := make(map[string]authz.Relation, len(ids))
	for _, id := range ids {
		roles[id] = authz.RelationOwner
	}
	return roles, nil
}

type environmentTestCheckerAuthorizer struct{}

func (environmentTestCheckerAuthorizer) Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error) {
	return true, nil
}

func (*environmentTestChecker) Check(_ context.Context, _ authz.Principal, relation authz.Relation, _ authz.Resource) (bool, error) {
	return relation == authz.RelationAdmin || relation == authz.RelationOwner || relation == authz.RelationViewer, nil
}

var _ interface {
	Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error)
} = (*environmentTestChecker)(nil)

type environmentPrincipalStatus struct{ enabled bool }

func (s *environmentPrincipalStatus) PrincipalEnabled(context.Context, authz.Principal) (bool, error) {
	return s.enabled, nil
}

type environmentTestLocker struct{ before func() }

func (l *environmentTestLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return fn(ctx)
}

func newEnvironmentTestService(t *testing.T, store *environmentTestStore, relationships *environmentTestRelationships) *EnvironmentService {
	t.Helper()
	authorizer, err := authz.NewRequestAuthorizer(&environmentTestChecker{}, &environmentPrincipalStatus{enabled: true}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestEnvironmentDiscoveryRejectsInactiveActors(t *testing.T) {
	activity := &environmentPrincipalStatus{}
	authorizer, err := authz.NewRequestAuthorizer(&environmentTestChecker{}, activity, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(&environmentTestStore{}, authorizer, &environmentTestRelationships{}, &environmentTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.ServiceAccount(uuid.NewString())
	if _, err := service.List(t.Context(), actor, "", 100, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("environment discovery for disabled actor = %v, want forbidden", err)
	}
}

func TestEnvironmentServiceCreatesAndUpdatesTimestamps(t *testing.T) {
	store := &environmentTestStore{values: make(map[uuid.UUID]db.EnvironmentRecord)}
	service := newEnvironmentTestService(t, store, &environmentTestRelationships{})
	actor := authz.User("user-1")
	created, err := service.Create(t.Context(), actor, "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if created.CreatedAt.IsZero() || !created.UpdatedAt.Equal(created.CreatedAt) {
		t.Fatalf("created timestamps = %s / %s, want matching nonzero dates", created.CreatedAt, created.UpdatedAt)
	}
	name := "Renamed"
	updated, err := service.Update(t.Context(), actor, created.ID, name)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.CreatedAt.Equal(created.CreatedAt) || updated.UpdatedAt.IsZero() {
		t.Fatalf("updated timestamps = %s / %s, want preserved creation and a nonzero update", updated.CreatedAt, updated.UpdatedAt)
	}
}

func TestEnvironmentServiceListFiltersAuthorizedEnvironmentsBySearch(t *testing.T) {
	actor := authz.User("user-1")
	alphaID, betaID := uuid.New(), uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
		alphaID: {ID: alphaID, Name: "Alpha"},
		betaID:  {ID: betaID, Name: "Beta"},
	}}
	relationships := &environmentTestRelationships{roles: map[string]authz.Relation{alphaID.String(): authz.RelationOwner, betaID.String(): authz.RelationOwner}, values: []authz.Relationship{
		{Principal: actor, Relation: authz.RelationOwner, Resource: authz.Environment(alphaID.String())},
		{Principal: actor, Relation: authz.RelationOwner, Resource: authz.Environment(betaID.String())},
	}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(context.Background(), actor, "beta", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Name != "Beta" || page.Items[0].Role != authz.RelationOwner {
		t.Fatalf("List(beta) = %+v, %v", page, err)
	}
	if _, err := service.List(context.Background(), actor, strings.Repeat("x", MaxEnvironmentSearchLength+1), 100, 0); !errors.Is(err, ErrEnvironmentInput) {
		t.Fatalf("List(long search) error = %v, want ErrEnvironmentInput", err)
	}
	if _, err := service.List(context.Background(), actor, strings.Repeat("界", MaxEnvironmentSearchLength), 100, 0); err != nil {
		t.Fatalf("List(multibyte search at limit) error = %v, want nil", err)
	}
	if _, err := service.List(context.Background(), actor, strings.Repeat("界", MaxEnvironmentSearchLength+1), 100, 0); !errors.Is(err, ErrEnvironmentInput) {
		t.Fatalf("List(multibyte search over limit) error = %v, want ErrEnvironmentInput", err)
	}
	if _, err := service.List(context.Background(), actor, "", -1, 0); !errors.Is(err, ErrEnvironmentInput) {
		t.Fatalf("List(negative limit) error = %v, want ErrEnvironmentInput", err)
	}
}

func TestEnvironmentServiceGlobalAdminListPaginatesBeyondFirstPage(t *testing.T) {
	values := make(map[uuid.UUID]db.EnvironmentRecord, 205)
	for index := 0; index < 205; index++ {
		id := uuid.New()
		values[id] = db.EnvironmentRecord{ID: id, Name: id.String()}
	}
	store := &environmentTestStore{values: values}
	relationships := &globalEnvironmentTestRelationships{environmentTestRelationships: &environmentTestRelationships{}}
	authorizer, err := authz.NewRequestAuthorizer(environmentTestCheckerAuthorizer{}, &environmentPrincipalStatus{enabled: true}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatalf("NewRequestAuthorizer() error = %v", err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{})
	if err != nil {
		t.Fatalf("NewEnvironmentService() error = %v", err)
	}
	page, err := service.List(context.Background(), authz.User("global-admin"), "", 50, 200)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if page.Total != 205 || len(page.Items) != 5 || page.Offset != 200 {
		t.Fatalf("page = %+v; want total 205 and final five items", page)
	}
}

func TestEnvironmentServicePaginatesLargeDirectory(t *testing.T) {
	values := make(map[uuid.UUID]db.EnvironmentRecord, 1001)
	roles := make(map[string]authz.Relation, 1001)
	for range 1001 {
		id := uuid.New()
		values[id] = db.EnvironmentRecord{ID: id, Name: id.String()}
		roles[id.String()] = authz.RelationViewer
	}
	store := &environmentTestStore{values: values}
	service := newEnvironmentTestService(t, store, &environmentTestRelationships{roles: roles})
	page, err := service.List(t.Context(), authz.User("member"), "", 100, 1000)
	if err != nil || len(page.Items) != 1 || page.Total != 1001 {
		t.Fatalf("List() = %d environments, %v; want the last environment", len(page.Items), err)
	}
	if store.listCalls != 1 {
		t.Fatalf("list required %d directory reads instead of one filtered page", store.listCalls)
	}
}

func TestEnvironmentServiceListUsesEngineRoleWithoutTraversingGroups(t *testing.T) {
	actor := authz.User("user-1")
	group := authz.Group("group-1")
	environmentID := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
		environmentID: {ID: environmentID, Name: "Production"},
	}}
	relationships := &environmentTestRelationships{roles: map[string]authz.Relation{environmentID.String(): authz.RelationViewer}, values: []authz.Relationship{
		{Principal: group, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID.String())},
	}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(context.Background(), actor, "", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Role != authz.RelationViewer {
		t.Fatalf("List() = %+v, %v; want group-derived environment", page, err)
	}
}

func TestEnvironmentServiceListIncludesScopedAccessWithoutEnvironmentRole(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Scoped"}}}
	relationships := &environmentTestRelationships{scoped: []authz.ScopedRole{{EnvironmentID: id.String(), ServerID: uuid.NewString(), ZoneID: "example.test.", Relation: authz.RelationAdmin}}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(t.Context(), authz.User("zone-admin"), "", 100, 0)
	if err != nil || len(page.Items) != 1 || page.Total != 1 || page.Items[0].Role != "" {
		t.Fatalf("scoped environment = %+v, %v; want visible without an environment role", page, err)
	}
}

func TestEnvironmentHierarchyFiltersBeforeSearchPaginationAndRetainsBroadRole(t *testing.T) {
	store := &environmentTestStore{values: make(map[uuid.UUID]db.EnvironmentRecord)}
	ids := make([]uuid.UUID, 205)
	for index := range ids {
		id := uuid.MustParse(fmt.Sprintf("00000000-0000-0000-0000-%012d", index+1))
		ids[index] = id
		store.values[id] = db.EnvironmentRecord{ID: id, Name: fmt.Sprintf("Match %d", index)}
	}
	relationships := &environmentTestRelationships{
		roles: map[string]authz.Relation{ids[3].String(): authz.RelationViewer},
		scoped: []authz.ScopedRole{
			{EnvironmentID: ids[3].String(), ServerID: uuid.NewString(), ZoneID: "selected.example.", Relation: authz.RelationAdmin},
			{EnvironmentID: ids[150].String(), ServerID: uuid.NewString(), Relation: authz.RelationOperator},
			{EnvironmentID: ids[199].String(), ServerID: uuid.NewString(), ZoneID: "selected.example.", Relation: authz.RelationAdmin},
		},
	}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(t.Context(), authz.User("reader"), "match", 1, 1)
	if err != nil || page.Total != 3 || len(page.Items) != 1 || page.Items[0].ID != ids[150] || page.Items[0].Role != "" {
		t.Fatalf("List(match, offset=1) = %+v, %v; want second visible environment and total 3", page, err)
	}
	value, err := service.Get(t.Context(), authz.User("reader"), ids[3])
	if err != nil || value.Role != authz.RelationViewer {
		t.Fatalf("Get(environment viewer and zone admin) = %+v, %v; want environment viewer role", value, err)
	}
	page, err = service.List(t.Context(), authz.User("reader"), "match 19", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != ids[199] {
		t.Fatalf("List(match 19) = %+v, %v; want the one authorized search match", page, err)
	}
}

func TestEnvironmentServiceListDoesNotOverrideEngineRoleWithRawGrants(t *testing.T) {
	actor := authz.User("user-1")
	group := authz.Group("group-1")
	environmentID := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
		environmentID: {ID: environmentID, Name: "Production"},
	}}
	relationships := &environmentTestRelationships{roles: map[string]authz.Relation{environmentID.String(): authz.RelationViewer}, values: []authz.Relationship{
		{Principal: actor, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID.String())},
		{Principal: group, Relation: authz.RelationOwner, Resource: authz.Environment(environmentID.String())},
	}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(context.Background(), actor, "", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Role != authz.RelationViewer {
		t.Fatalf("List() = %+v, %v; want engine's viewer role despite raw owner tuple", page, err)
	}
}

func TestEnvironmentServiceListFailsClosedWhenEngineFails(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Production"}}}
	service := newEnvironmentTestService(t, store, &environmentTestRelationships{fail: true})
	if _, err := service.List(context.Background(), authz.User("user-1"), "", 100, 0); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("List() error = %v, want authorization failure", err)
	}
}

func TestEnvironmentServiceCreateCompensatesAuthorizationFailure(t *testing.T) {
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{}}
	relationships := &environmentTestRelationships{fail: true}
	service := newEnvironmentTestService(t, store, relationships)
	_, err := service.Create(context.Background(), authz.User("user-1"), "Acme")
	if err == nil {
		t.Fatal("Create() error = nil")
	}
	if len(store.values) != 0 {
		t.Fatalf("environments after failed create = %d, want 0", len(store.values))
	}
}

func TestEnvironmentServiceCreateRejectsDisabledActorInsideMutationLock(t *testing.T) {
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{}}
	relationships := &environmentTestRelationships{}
	status := &environmentPrincipalStatus{enabled: true}
	authorizer, err := authz.NewRequestAuthorizer(&environmentTestChecker{}, status, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{
		before: func() { status.enabled = false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(context.Background(), authz.User("user-1"), "Acme"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Create() error = %v, want forbidden for disabled actor", err)
	}
	if len(store.values) != 0 || len(relationships.values) != 0 {
		t.Fatalf("disabled create left state: environments=%d relationships=%d", len(store.values), len(relationships.values))
	}
}

func TestEnvironmentServiceCreateWritesOwnerBeforePublishing(t *testing.T) {
	relationships := &environmentTestRelationships{}
	insertFailure := errors.New("environment insert refused")
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{}, beforeCreate: func(record db.EnvironmentRecord) error {
		if len(relationships.values) != 1 || relationships.values[0].Resource != authz.Environment(record.ID.String()) ||
			relationships.values[0].Relation != authz.RelationOwner {
			t.Fatal("environment insert ran before creating its owner")
		}
		return insertFailure
	}}
	service := newEnvironmentTestService(t, store, relationships)
	if _, err := service.Create(t.Context(), authz.User("user-1"), "Acme"); !errors.Is(err, insertFailure) {
		t.Fatalf("environment insert failure = %v", err)
	}
	if len(store.values) != 0 {
		t.Fatal("environment was published after a failed insert")
	}
}

func TestEnvironmentServiceUpdateRejectsDisabledActorInsideMutationLock(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{
		values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}},
	}
	relationships := &environmentTestRelationships{}
	status := &environmentPrincipalStatus{enabled: true}
	authorizer, err := authz.NewRequestAuthorizer(&environmentTestChecker{}, status, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{
		before: func() { status.enabled = false },
	})
	if err != nil {
		t.Fatal(err)
	}
	newName := "Changed"
	if _, err := service.Update(context.Background(), authz.User("user-1"), id, newName); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("Update() error = %v, want hidden denial for disabled actor", err)
	}
	if store.values[id].Name != "Acme" {
		t.Fatalf("disabled update changed environment name to %q", store.values[id].Name)
	}
}

func TestEnvironmentServiceDeleteRejectsDisabledActorInsideMutationLock(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{
		values:     map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}},
		hasServers: map[uuid.UUID]bool{id: false},
	}
	relationships := &environmentTestRelationships{values: []authz.Relationship{{Principal: authz.User("user-1"), Relation: authz.RelationOwner, Resource: authz.Environment(id.String())}}}
	status := &environmentPrincipalStatus{enabled: true}
	authorizer, err := authz.NewRequestAuthorizer(&environmentTestChecker{}, status, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{
		before: func() { status.enabled = false },
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := service.Delete(context.Background(), authz.User("user-1"), id); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("Delete() error = %v, want hidden denial for disabled actor", err)
	}
	if _, ok := store.values[id]; !ok {
		t.Fatal("disabled actor deleted environment")
	}
}

func TestEnvironmentServiceDeleteGuardsDependenciesAndRemovesRelationships(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}}, hasServers: map[uuid.UUID]bool{id: true}}
	relationships := &environmentTestRelationships{values: []authz.Relationship{{Principal: authz.User("user-1"), Relation: authz.RelationOwner, Resource: authz.Environment(id.String())}}}
	service := newEnvironmentTestService(t, store, relationships)
	if err := service.Delete(context.Background(), authz.User("user-1"), id); !errors.Is(err, ErrEnvironmentDependencies) {
		t.Fatalf("Delete() error = %v, want dependency conflict", err)
	}
	store.hasServers[id] = false
	if err := service.Delete(context.Background(), authz.User("user-1"), id); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, ok := store.values[id]; ok {
		t.Fatal("environment remains after delete")
	}
	if len(relationships.values) != 0 {
		t.Fatalf("relationships after delete = %d, want 0", len(relationships.values))
	}
}

func TestEnvironmentServiceDeleteResumesGrantCleanup(t *testing.T) {
	id := uuid.New()
	owner := authz.User("owner")
	resource := authz.Environment(id.String())
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}}}
	relationships := &environmentTestRelationships{
		values: []authz.Relationship{
			{Principal: authz.User("viewer"), Relation: authz.RelationViewer, Resource: resource},
			{Principal: owner, Relation: authz.RelationOwner, Resource: resource},
		},
		deleteFailAfterWrite: true,
	}
	service := newEnvironmentTestService(t, store, relationships)
	store.deleteErr = errors.New("database rejected deletion")
	if err := service.Delete(t.Context(), owner, id); !errors.Is(err, store.deleteErr) {
		t.Fatalf("Delete() = %v, want database error", err)
	}
	if len(store.values) != 1 || len(relationships.values) != 2 {
		t.Fatal("an unconfirmed deletion changed environment or grants")
	}
	store.deleteErr = nil
	if err := service.Delete(t.Context(), owner, id); err == nil {
		t.Fatal("Delete() succeeded despite interrupted grant cleanup")
	}
	if len(store.values) != 0 || len(relationships.values) != 1 || relationships.values[0].Principal != owner {
		t.Fatalf("partial deletion: environments=%v grants=%v", store.values, relationships.values)
	}
	if err := service.Delete(t.Context(), owner, id); err != nil || len(relationships.values) != 0 {
		t.Fatalf("retry = %v, remaining grants=%v", err, relationships.values)
	}
}

func (r *environmentTestRelationships) DeleteEnvironmentGrants(ctx context.Context, id string) (bool, error) {
	grants, err := r.ListEnvironmentMemberships(ctx, id)
	if err != nil {
		return false, err
	}
	for _, grant := range grants {
		if err := r.Delete(ctx, grant.Principal, grant.Relation, grant.Resource); err != nil {
			return false, err
		}
	}
	return len(grants) > 0, nil
}

func (c *environmentTestChecker) CheckZone(ctx context.Context, p authz.Principal, r authz.Relation, _ string, target authz.ZoneTarget) (bool, error) {
	return c.Check(ctx, p, r, authz.Server(target.ServerID))
}

func unavailableTestCredential(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func (c environmentTestCheckerAuthorizer) CheckZone(ctx context.Context, p authz.Principal, r authz.Relation, _ string, target authz.ZoneTarget) (bool, error) {
	return c.Check(ctx, p, r, authz.Server(target.ServerID))
}

func TestEnvironmentTextRejectsInvalidInput(t *testing.T) {
	for _, input := range []struct{ operation, text string }{
		{"create", "Production\x00DNS"},
		{"rename", "Production\x00DNS"},
		{"search NUL", "Production\x00DNS"},
		{"search invalid UTF-8", "Production\xffDNS"},
	} {
		t.Run(input.operation, func(t *testing.T) {
			id := uuid.New()
			store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Production"}}}
			service := newEnvironmentTestService(t, store, &environmentTestRelationships{})
			actor, text := authz.User("administrator"), input.text
			var err error
			switch input.operation {
			case "create":
				_, err = service.Create(t.Context(), actor, text)
			case "rename":
				_, err = service.Update(t.Context(), actor, id, text)
			case "search NUL", "search invalid UTF-8":
				_, err = service.List(t.Context(), actor, text, 50, 0)
			}
			if !errors.Is(err, ErrEnvironmentInput) {
				t.Fatalf("%s = %v, want invalid environment input", input.operation, err)
			}
			if len(store.values) != 1 || store.values[id].Name != "Production" || store.listCalls != 0 {
				t.Fatal("invalid text changed or searched the environment directory")
			}
		})
	}
}

func (c *environmentTestChecker) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
}

func (c environmentTestCheckerAuthorizer) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
}
