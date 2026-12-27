package environment

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

var environmentTestUserID = uuid.NewSHA1(uuid.Nil, []byte("user-1"))

type environmentTestStore struct {
	values               map[uuid.UUID]db.EnvironmentRecord
	registrations        map[db.ParentRef]uuid.UUID
	beforeCreate         func(db.EnvironmentRecord) error
	beforeList           func()
	listCalls            int
	deleteFailAfterWrite bool
	deleteErr            error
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
func (s *environmentTestStore) ListEnvironments(_ context.Context, search string, allowedIDs []uuid.UUID, scoped []db.ResourceRegistration, limit, offset int) ([]db.EnvironmentRecord, int64, error) {
	s.listCalls++
	if s.beforeList != nil {
		s.beforeList()
	}
	values := make([]db.EnvironmentRecord, 0, len(s.values))
	for _, value := range s.values {
		visible := allowedIDs == nil && len(scoped) == 0 || slices.Contains(allowedIDs, value.ID) ||
			slices.ContainsFunc(scoped, func(path db.ResourceRegistration) bool {
				return path.EnvironmentID == value.ID && s.registrations[path.Parent] == value.ID
			})
		if visible && strings.Contains(strings.ToLower(value.Name), strings.ToLower(search)) {
			values = append(values, value)
		}
	}
	sort.Slice(values, func(i, j int) bool { return values[i].ID.String() < values[j].ID.String() })
	if offset >= len(values) {
		return []db.EnvironmentRecord{}, int64(len(values)), nil
	}
	end := len(values)
	if limit > 0 {
		end = min(end, offset+limit)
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
	if _, ok := s.values[id]; !ok {
		return db.ErrEnvironmentNotFound
	}
	delete(s.values, id)
	if s.deleteFailAfterWrite {
		s.deleteFailAfterWrite = false
		return errors.New("environment delete committed before failure")
	}
	return nil
}

type environmentTestRelationships struct {
	values               []authz.Relationship
	roles                map[authz.Resource]authz.Relation
	scoped               map[authz.Resource]authz.Relation
	global               bool
	beforeRoles          func()
	fail                 bool
	deleteFailAfterWrite bool
}

func (r *environmentTestRelationships) ListEnvironmentPaths(_ context.Context, _ authz.Principal, environmentID uuid.UUID, _ ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	if r.fail {
		return nil, authz.ErrAuthorizationStore
	}
	if environmentID != uuid.Nil {
		return r.scoped, nil
	}
	if r.global {
		return nil, nil
	}
	paths := make(map[authz.Resource]authz.Relation, len(r.roles)+len(r.scoped))
	maps.Copy(paths, r.scoped)
	for resource := range r.roles {
		paths[resource] = authz.RelationViewer
	}
	return paths, nil
}

func (r *environmentTestRelationships) ResourceRoles(ctx context.Context, principal authz.Principal, resources []authz.Resource, _ ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	if r.fail {
		return nil, authz.ErrAuthorizationStore
	}
	if r.beforeRoles != nil {
		r.beforeRoles()
	}
	roles := make(map[authz.Resource]authz.Relation)
	for _, resource := range resources {
		if role, _ := r.ResourceRole(ctx, principal, resource); role != "" {
			roles[resource] = role
		}
	}
	return roles, nil
}

func (r *environmentTestRelationships) ResourceRole(_ context.Context, _ authz.Principal, resource authz.Resource, _ ...authz.Relation) (authz.Relation, error) {
	if r.fail {
		return "", authz.ErrAuthorizationStore
	}
	if r.global {
		return authz.RelationOwner, nil
	}
	return r.roles[resource], nil
}

func (r *environmentTestRelationships) ChangeEnvironmentGrant(_ context.Context, principal authz.Principal, _, relation authz.Relation, environmentID uuid.UUID, _, _ []authz.ResourceTarget) error {
	if r.fail {
		return errors.New("authorization write failed")
	}
	r.values = append(r.values, authz.Relationship{Principal: principal, Relation: relation, Resource: authz.Environment(environmentID)})
	return nil
}

type environmentTestChecker struct{}

type deniedEnvironmentTestChecker struct{}

func (deniedEnvironmentTestChecker) ResourceRole(context.Context, authz.Principal, authz.Resource, ...authz.Relation) (authz.Relation, error) {
	return "", nil
}

func TestEnvironmentGetIncludesScopedAncestorsWithoutBroadRole(t *testing.T) {
	for _, itemID := range []string{"", "selected/item"} {
		t.Run("item="+itemID, func(t *testing.T) {
			id, hiddenID, parent := uuid.New(), uuid.New(), db.ParentRef{Kind: "catalog", ID: uuid.New()}
			store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
				id: {ID: id, Name: "Visible ancestor"}, hiddenID: {ID: hiddenID, Name: "Hidden"},
			}, registrations: map[db.ParentRef]uuid.UUID{parent: id}}
			path := authz.Parent(id, parent)
			if itemID != "" {
				path = authz.Item(id, authz.ResourceTarget{Parent: parent, ItemID: itemID})
			}
			relationships := &environmentTestRelationships{scoped: map[authz.Resource]authz.Relation{path: authz.RelationOperator}}
			authorizer, err := authz.NewRequestAuthorizer((&deniedEnvironmentTestChecker{}).ResourceRole, (&environmentPrincipalStatus{enabled: true}).AllowsBrowserPrincipal, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{})
			if err != nil {
				t.Fatal(err)
			}
			actor := authz.User(uuid.New())
			value, err := service.Get(t.Context(), actor, id)
			if err != nil || value.ID != id || value.Role != "" {
				t.Fatalf("Get(scoped ancestor) = %+v, %v; want visible without a broad role", value, err)
			}
			if _, err := service.Get(t.Context(), actor, hiddenID); !errors.Is(err, authz.ErrNotFound) {
				t.Fatalf("Get(unrelated environment) = %v; want hidden", err)
			}
			delete(store.registrations, parent)
			if _, err := service.Get(t.Context(), actor, id); !errors.Is(err, authz.ErrNotFound) {
				t.Fatalf("Get(detached ancestor) = %v; want hidden", err)
			}
		})
	}
}

func (*environmentTestChecker) ResourceRole(_ context.Context, _ authz.Principal, _ authz.Resource, roles ...authz.Relation) (authz.Relation, error) {
	for _, role := range roles {
		if role == authz.RelationAdmin || role == authz.RelationOwner || role == authz.RelationViewer {
			return role, nil
		}
	}
	return "", nil
}

type environmentPrincipalStatus struct{ enabled bool }

func (s *environmentPrincipalStatus) AllowsBrowserPrincipal(context.Context, authz.Principal) bool {
	return s.enabled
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
	authorizer, err := authz.NewRequestAuthorizer((&environmentTestChecker{}).ResourceRole, (&environmentPrincipalStatus{enabled: true}).AllowsBrowserPrincipal, unavailableTestCredential, nil)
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
	authorizer, err := authz.NewRequestAuthorizer((&environmentTestChecker{}).ResourceRole, activity.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(&environmentTestStore{}, authorizer, &environmentTestRelationships{}, &environmentTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.ServiceAccount(uuid.New())
	if _, err := service.List(t.Context(), actor, "", 100, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("environment discovery for disabled actor = %v, want forbidden", err)
	}
}

func TestEnvironmentServiceCreatesAndUpdatesTimestamps(t *testing.T) {
	store := &environmentTestStore{values: make(map[uuid.UUID]db.EnvironmentRecord)}
	service := newEnvironmentTestService(t, store, &environmentTestRelationships{})
	actor := authz.User(environmentTestUserID)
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
	actor := authz.User(environmentTestUserID)
	alphaID, betaID := uuid.New(), uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
		alphaID: {ID: alphaID, Name: "Alpha"},
		betaID:  {ID: betaID, Name: "Beta"},
	}}
	relationships := &environmentTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(alphaID): authz.RelationOwner, authz.Environment(betaID): authz.RelationOwner}, values: []authz.Relationship{
		{Principal: actor, Relation: authz.RelationOwner, Resource: authz.Environment(alphaID)},
		{Principal: actor, Relation: authz.RelationOwner, Resource: authz.Environment(betaID)},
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
	service := newEnvironmentTestService(t, &environmentTestStore{values: values}, &environmentTestRelationships{global: true})
	page, err := service.List(context.Background(), authz.User(uuid.New()), "", 50, 200)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if page.Total != 205 || len(page.Items) != 5 || page.Offset != 200 || page.Items[0].Role != authz.RelationOwner {
		t.Fatalf("page = %+v; want total 205 and final five items with owner access", page)
	}
}

func TestEnvironmentServicePaginatesLargeDirectory(t *testing.T) {
	values := make(map[uuid.UUID]db.EnvironmentRecord, 1001)
	roles := make(map[authz.Resource]authz.Relation, 1001)
	for range 1001 {
		id := uuid.New()
		values[id] = db.EnvironmentRecord{ID: id, Name: id.String()}
		roles[authz.Environment(id)] = authz.RelationViewer
	}
	store := &environmentTestStore{values: values}
	service := newEnvironmentTestService(t, store, &environmentTestRelationships{roles: roles})
	page, err := service.List(t.Context(), authz.User(uuid.New()), "", 100, 1000)
	if err != nil || len(page.Items) != 1 || page.Total != 1001 {
		t.Fatalf("List() = %d environments, %v; want the last environment", len(page.Items), err)
	}
	if store.listCalls != 1 {
		t.Fatalf("list required %d directory reads instead of one filtered page", store.listCalls)
	}
}

func TestEnvironmentServiceListUsesEngineRoleWithoutTraversingGroups(t *testing.T) {
	actor := authz.User(environmentTestUserID)
	group := authz.Group(uuid.New())
	environmentID := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
		environmentID: {ID: environmentID, Name: "Production"},
	}}
	relationships := &environmentTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): authz.RelationViewer}, values: []authz.Relationship{
		{Principal: group, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)},
	}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(context.Background(), actor, "", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Role != authz.RelationViewer {
		t.Fatalf("List() = %+v, %v; want group-derived environment", page, err)
	}
}

func TestEnvironmentServiceListIncludesScopedAccessWithoutEnvironmentRole(t *testing.T) {
	id, parent := uuid.New(), db.ParentRef{Kind: "catalog", ID: uuid.New()}
	store := &environmentTestStore{
		values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Scoped"}}, registrations: map[db.ParentRef]uuid.UUID{parent: id},
	}
	path := authz.Item(id, authz.ResourceTarget{Parent: parent, ItemID: "opaque-item"})
	relationships := &environmentTestRelationships{scoped: map[authz.Resource]authz.Relation{path: authz.RelationAdmin}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(t.Context(), authz.User(uuid.New()), "", 100, 0)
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
	primary := db.ParentRef{Kind: "catalog", ID: uuid.New()}
	relationships := &environmentTestRelationships{
		roles: map[authz.Resource]authz.Relation{authz.Environment(ids[3]): authz.RelationViewer},
		scoped: map[authz.Resource]authz.Relation{
			authz.Item(ids[3], authz.ResourceTarget{Parent: primary, ItemID: "selected/item"}):                                         authz.RelationAdmin,
			authz.Parent(ids[150], db.ParentRef{Kind: "catalog", ID: uuid.New()}):                                                      authz.RelationOperator,
			authz.Item(ids[199], authz.ResourceTarget{Parent: db.ParentRef{Kind: "catalog", ID: uuid.New()}, ItemID: "selected/item"}): authz.RelationAdmin,
		},
	}
	store.registrations = make(map[db.ParentRef]uuid.UUID)
	for grant := range relationships.scoped {
		store.registrations[grant.Parent] = grant.EnvironmentID
	}
	relationships.scoped[authz.Parent(ids[0], primary)] = authz.RelationViewer
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(t.Context(), authz.User(uuid.New()), "match", 1, 1)
	if err != nil || page.Total != 3 || len(page.Items) != 1 || page.Items[0].ID != ids[150] || page.Items[0].Role != "" {
		t.Fatalf("List(match, offset=1) = %+v, %v; want second visible environment and total 3", page, err)
	}
	value, err := service.Get(t.Context(), authz.User(uuid.New()), ids[3])
	if err != nil || value.Role != authz.RelationViewer {
		t.Fatalf("Get(environment viewer and item admin) = %+v, %v; want environment viewer role", value, err)
	}
	page, err = service.List(t.Context(), authz.User(uuid.New()), "match 19", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != ids[199] {
		t.Fatalf("List(match 19) = %+v, %v; want the one authorized search match", page, err)
	}
}

func TestEnvironmentServiceListDoesNotOverrideEngineRoleWithRawGrants(t *testing.T) {
	actor := authz.User(environmentTestUserID)
	group := authz.Group(uuid.New())
	environmentID := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{
		environmentID: {ID: environmentID, Name: "Production"},
	}}
	relationships := &environmentTestRelationships{roles: map[authz.Resource]authz.Relation{authz.Environment(environmentID): authz.RelationViewer}, values: []authz.Relationship{
		{Principal: actor, Relation: authz.RelationViewer, Resource: authz.Environment(environmentID)},
		{Principal: group, Relation: authz.RelationOwner, Resource: authz.Environment(environmentID)},
	}}
	service := newEnvironmentTestService(t, store, relationships)
	page, err := service.List(context.Background(), actor, "", 100, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Role != authz.RelationViewer {
		t.Fatalf("List() = %+v, %v; want engine's viewer role despite raw owner tuple", page, err)
	}
}

func TestEnvironmentReadsDiscardDataAfterRevocation(t *testing.T) {
	id := uuid.New()
	actor := authz.User(environmentTestUserID)
	access := &environmentTestRelationships{global: true}
	store := &environmentTestStore{
		values:     map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Production"}},
		beforeList: func() { access.global = false },
	}
	service := newEnvironmentTestService(t, store, access)
	for _, offset := range []int{0, 1} {
		access.global = true
		page, err := service.List(t.Context(), actor, "", 1, offset)
		if !errors.Is(err, errVisibilityChanged) || page.Total != 0 || len(page.Items) != 0 {
			t.Fatalf("revoked page at offset %d = %+v, %v", offset, page, err)
		}
	}
	access.global = true
	if _, err := service.Get(t.Context(), actor, id); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("revoked detail = %v, want hidden", err)
	}

	// An off-page revocation changes the total even if this page has no rows.
	access.roles = map[authz.Resource]authz.Relation{authz.Environment(id): authz.RelationViewer}
	store.beforeList = func() { clear(access.roles) }
	if page, err := service.List(t.Context(), actor, "", 1, 1); !errors.Is(err, errVisibilityChanged) || page.Total != 0 {
		t.Fatalf("changed catalog returned total %d, %v", page.Total, err)
	}
	store.beforeList = nil
	access.roles[authz.Environment(id)] = authz.RelationViewer
	access.beforeRoles = func() { clear(access.roles) }
	if page, err := service.List(t.Context(), actor, "", 1, 0); !errors.Is(err, errVisibilityChanged) || page.Total != 0 || len(page.Items) != 0 {
		t.Fatalf("lost role returned page %+v, %v", page, err)
	}
}

func TestEnvironmentServiceListFailsClosedWhenEngineFails(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Production"}}}
	service := newEnvironmentTestService(t, store, &environmentTestRelationships{fail: true})
	if _, err := service.List(context.Background(), authz.User(environmentTestUserID), "", 100, 0); !errors.Is(err, authz.ErrAuthorizationStore) {
		t.Fatalf("List() error = %v, want authorization failure", err)
	}
}

func TestEnvironmentServiceCreateCompensatesAuthorizationFailure(t *testing.T) {
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{}}
	relationships := &environmentTestRelationships{fail: true}
	service := newEnvironmentTestService(t, store, relationships)
	_, err := service.Create(context.Background(), authz.User(environmentTestUserID), "Acme")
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
	authorizer, err := authz.NewRequestAuthorizer((&environmentTestChecker{}).ResourceRole, status.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{
		before: func() { status.enabled = false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(context.Background(), authz.User(environmentTestUserID), "Acme"); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Create() error = %v, want forbidden for disabled actor", err)
	}
	if len(store.values) != 0 || len(relationships.values) != 0 {
		t.Fatalf("disabled create left state: environments=%d relationships=%d", len(store.values), len(relationships.values))
	}
}

func TestEnvironmentServiceCreateWritesOwnerBeforePublishing(t *testing.T) {
	actor := authz.User(environmentTestUserID)
	insertFailure := errors.New("environment insert unconfirmed")
	for _, committed := range []bool{false, true} {
		store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{}}
		relationships := &environmentTestRelationships{}
		var owner authz.Relationship
		store.beforeCreate = func(record db.EnvironmentRecord) error {
			owner = authz.Relationship{Principal: actor, Resource: authz.Environment(record.ID), Relation: authz.RelationOwner}
			if !slices.Equal(relationships.values, []authz.Relationship{owner}) {
				t.Fatal("environment insert ran before creating its owner")
			}
			if committed {
				store.values[record.ID] = record
			}
			return insertFailure
		}
		service := newEnvironmentTestService(t, store, relationships)
		if _, err := service.Create(t.Context(), actor, "Acme"); !errors.Is(err, insertFailure) {
			t.Fatalf("environment insert failure = %v", err)
		}
		if _, found := store.values[owner.Resource.EnvironmentID]; found != committed {
			t.Fatal("unexpected publication after insert error")
		}
		if committed && !slices.Equal(relationships.values, []authz.Relationship{owner}) {
			t.Fatal("a lost insert reply left the published environment without its owner")
		}
	}
}

func TestEnvironmentServiceUpdateRejectsDisabledActorInsideMutationLock(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{
		values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}},
	}
	relationships := &environmentTestRelationships{}
	status := &environmentPrincipalStatus{enabled: true}
	authorizer, err := authz.NewRequestAuthorizer((&environmentTestChecker{}).ResourceRole, status.AllowsBrowserPrincipal, unavailableTestCredential, nil)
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
	if _, err := service.Update(context.Background(), authz.User(environmentTestUserID), id, newName); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("Update() error = %v, want hidden denial for disabled actor", err)
	}
	if store.values[id].Name != "Acme" {
		t.Fatalf("disabled update changed environment name to %q", store.values[id].Name)
	}
}

func TestEnvironmentServiceDeleteRejectsDisabledActorInsideMutationLock(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{
		values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}},
	}
	relationships := &environmentTestRelationships{values: []authz.Relationship{{Principal: authz.User(environmentTestUserID), Relation: authz.RelationOwner, Resource: authz.Environment(id)}}}
	status := &environmentPrincipalStatus{enabled: true}
	authorizer, err := authz.NewRequestAuthorizer((&environmentTestChecker{}).ResourceRole, status.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewEnvironmentService(store, authorizer, relationships, &environmentTestLocker{
		before: func() { status.enabled = false },
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := service.Delete(context.Background(), authz.User(environmentTestUserID), id); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("Delete() error = %v, want hidden denial for disabled actor", err)
	}
	if _, ok := store.values[id]; !ok {
		t.Fatal("disabled actor deleted environment")
	}
}

func TestEnvironmentServiceDeleteGuardsDependenciesAndRemovesRelationships(t *testing.T) {
	id := uuid.New()
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}}, deleteErr: db.ErrEnvironmentDependencies}
	relationships := &environmentTestRelationships{values: []authz.Relationship{{Principal: authz.User(environmentTestUserID), Relation: authz.RelationOwner, Resource: authz.Environment(id)}}}
	service := newEnvironmentTestService(t, store, relationships)
	if err := service.Delete(context.Background(), authz.User(environmentTestUserID), id); !errors.Is(err, ErrEnvironmentDependencies) {
		t.Fatalf("Delete() error = %v, want dependency conflict", err)
	}
	if _, ok := store.values[id]; !ok || len(relationships.values) != 1 {
		t.Fatal("dependency conflict changed the environment or grants")
	}
	store.deleteErr = nil
	if err := service.Delete(context.Background(), authz.User(environmentTestUserID), id); err != nil {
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
	owner := authz.User(uuid.New())
	resource := authz.Environment(id)
	store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Acme"}}}
	relationships := &environmentTestRelationships{
		values: []authz.Relationship{
			{Principal: authz.User(uuid.New()), Relation: authz.RelationViewer, Resource: resource},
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

func (r *environmentTestRelationships) DeleteResourceGrants(_ context.Context, resources ...authz.Resource) (bool, error) {
	matches := func(grant authz.Relationship) bool { return slices.Contains(resources, grant.Resource) }
	index := slices.IndexFunc(r.values, matches)
	if index < 0 {
		return false, nil
	}
	if r.fail {
		return false, errors.New("authorization write failed")
	}
	if r.deleteFailAfterWrite {
		r.deleteFailAfterWrite = false
		r.values = slices.Delete(r.values, index, index+1)
		return false, errors.New("authorization delete committed before failure")
	}
	r.values = slices.DeleteFunc(r.values, matches)
	return true, nil
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func TestEnvironmentTextRejectsInvalidInput(t *testing.T) {
	for _, input := range []struct{ operation, text string }{
		{"create", "Production\x00Team"},
		{"rename", "Production\x00Team"},
		{"search NUL", "Production\x00Team"},
		{"search invalid UTF-8", "Production\xffTeam"},
	} {
		t.Run(input.operation, func(t *testing.T) {
			id := uuid.New()
			store := &environmentTestStore{values: map[uuid.UUID]db.EnvironmentRecord{id: {ID: id, Name: "Production"}}}
			service := newEnvironmentTestService(t, store, &environmentTestRelationships{})
			actor, text := authz.User(uuid.New()), input.text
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
