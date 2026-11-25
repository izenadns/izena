package identity

import (
	"context"
	"errors"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type userRelationshipsFake struct {
	mu                   sync.Mutex
	deleteFailAfterWrite bool
	values               map[authz.Relationship]bool
	ownerRetentionErr    error
	zoneGrants           []authz.Relationship
}

func newUserRelationshipsFake() *userRelationshipsFake {
	return &userRelationshipsFake{values: make(map[authz.Relationship]bool)}
}

func (r *userRelationshipsFake) Ensure(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values[authz.Relationship{Principal: principal.Identity(), Relation: relation, Resource: resource}] = true
	return nil
}

func (r *userRelationshipsFake) ListMemberships(_ context.Context, principal authz.Principal) ([]authz.Relationship, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]authz.Relationship, 0)
	for grant := range r.values {
		if grant.Principal == principal.Identity() && grant.Resource.Kind == authz.ResourceEnvironment {
			grant.Principal = principal
			result = append(result, grant)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Resource.EnvironmentID != result[j].Resource.EnvironmentID {
			return result[i].Resource.EnvironmentID.String() < result[j].Resource.EnvironmentID.String()
		}
		return result[i].Relation < result[j].Relation
	})
	return result, nil
}

func (r *userRelationshipsFake) has(principal authz.Principal, relation authz.Relation, resource authz.Resource) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.values[authz.Relationship{Principal: principal.Identity(), Relation: relation, Resource: resource}]
}

func (r *userRelationshipsFake) readPrincipalGrants(ctx context.Context, principal authz.Principal) ([]authz.Relationship, error) {
	memberships, err := r.ListMemberships(ctx, principal)
	if err != nil {
		return nil, err
	}
	for _, grant := range r.zoneGrants {
		if grant.Principal == principal {
			memberships = append(memberships, grant)
		}
	}
	return memberships, nil
}

func (r *userRelationshipsFake) DeletePrincipalGrants(ctx context.Context, principal authz.Principal) error {
	grants, err := r.readPrincipalGrants(ctx, principal)
	if err != nil {
		return err
	}
	return r.deletePrincipalGrants(ctx, principal, grants)
}

func (r *userRelationshipsFake) deletePrincipalGrants(_ context.Context, principal authz.Principal, grants []authz.Relationship) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, grant := range grants {
		grant.Principal = principal.Identity()
		delete(r.values, grant)
	}
	r.zoneGrants = slices.DeleteFunc(r.zoneGrants, func(grant authz.Relationship) bool {
		return slices.Contains(grants, grant)
	})
	delete(r.values, authz.Relationship{Principal: principal.Identity(), Relation: authz.RelationAdmin, Resource: authz.System()})
	if r.deleteFailAfterWrite {
		r.deleteFailAfterWrite = false
		return errors.New("relationship delete committed before failure")
	}
	return nil
}

type userLifecycleFixture struct {
	service       *UserService
	users         *userRepositoryFake
	relationships *userRelationshipsFake
	credentials   *userSessionRevokerFake
	first, second uuid.UUID
	actor         authz.Principal
}

func newUserLifecycleFixture(t *testing.T) *userLifecycleFixture {
	t.Helper()
	f := &userLifecycleFixture{first: uuid.New(), second: uuid.New(), actor: authz.User(uuid.New()), credentials: &userSessionRevokerFake{}}
	f.users = &userRepositoryFake{users: []db.UserRecord{{ID: f.first, IdentityProvider: "local", Status: "active"}, {ID: f.second, IdentityProvider: "local", Status: "active"}}}
	f.relationships = newUserRelationshipsFake()
	var err error
	f.service, err = NewUserService(f.users, &userPasswordFake{}, userAuthorizerFake{}, f.relationships, f.credentials, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *userLifecycleFixture) setStatus(t *testing.T, id uuid.UUID, status string) {
	t.Helper()
	now := time.Now().UTC()
	var disabled *time.Time
	if status != "active" {
		disabled = &now
	}
	if _, err := f.users.SetUserStatus(t.Context(), id, status, disabled); err != nil {
		t.Fatal(err)
	}
}

func (r *userRelationshipsFake) EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal, *bool) error {
	return r.ownerRetentionErr
}
