package identity

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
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
	values               map[string]bool
	ownerRetentionErr    error
	zoneGrants           []authz.Relationship
}

func newUserRelationshipsFake() *userRelationshipsFake {
	return &userRelationshipsFake{values: make(map[string]bool)}
}

func (r *userRelationshipsFake) key(principal authz.Principal, relation authz.Relation, resource authz.Resource) string {
	return principal.String() + "|" + string(relation) + "|" + string(resource.Kind) + ":" + resource.ID
}

func (r *userRelationshipsFake) Ensure(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values[r.key(principal, relation, resource)] = true
	return nil
}

func (r *userRelationshipsFake) ListMemberships(_ context.Context, principal authz.Principal) ([]authz.Relationship, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	result := make([]authz.Relationship, 0)
	for key, present := range r.values {
		if !present || !strings.HasPrefix(key, principal.String()+"|") {
			continue
		}
		parts := strings.Split(key, "|")
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "environment:") {
			continue
		}
		result = append(result, authz.Relationship{Principal: principal, Relation: authz.Relation(parts[1]), Resource: authz.Environment(strings.TrimPrefix(parts[2], "environment:"))})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Resource.ID != result[j].Resource.ID {
			return result[i].Resource.ID < result[j].Resource.ID
		}
		return result[i].Relation < result[j].Relation
	})
	return result, nil
}

func (r *userRelationshipsFake) has(principal authz.Principal, relation authz.Relation, resource authz.Resource) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.values[r.key(principal, relation, resource)]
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
		delete(r.values, r.key(principal, grant.Relation, grant.Resource))
	}
	r.zoneGrants = slices.DeleteFunc(r.zoneGrants, func(grant authz.Relationship) bool {
		return slices.Contains(grants, grant)
	})
	delete(r.values, r.key(principal, authz.RelationAdmin, authz.System("global")))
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
	f := &userLifecycleFixture{first: uuid.New(), second: uuid.New(), actor: authz.User(uuid.NewString()), credentials: &userSessionRevokerFake{}}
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

func (r *userRelationshipsFake) EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal) error {
	return r.ownerRetentionErr
}
