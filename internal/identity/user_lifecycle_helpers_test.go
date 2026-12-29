package identity

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type userRelationshipsFake struct {
	retentionErr error
	deleteErr    error
	removals     []authz.Principal
}

func (r *userRelationshipsFake) EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal, *bool) error {
	return r.retentionErr
}

func (r *userRelationshipsFake) DeletePrincipalGrants(_ context.Context, p authz.Principal) error {
	r.removals = append(r.removals, p)
	return r.deleteErr
}

type userSessionRevokerFake struct {
	before  func(context.Context, uuid.UUID)
	calls   int
	deleted []uuid.UUID
	err     error
}

func (r *userSessionRevokerFake) DeleteUserCredentials(ctx context.Context, user db.UserRecord) error {
	id := user.ID
	if r.before != nil {
		r.before(ctx, id)
	}
	r.deleted = append(r.deleted, id)
	return r.err
}

func (r *userSessionRevokerFake) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	if r.before != nil {
		r.before(ctx, user.ID)
	}
	r.calls++
	return r.err
}

type userLifecycleFixture struct {
	service       *UserService
	users         *userRepositoryFake
	relationships *userRelationshipsFake
	credentials   *userSessionRevokerFake
	id            uuid.UUID
	actor         authz.Principal
}

func newUserLifecycleFixture(t *testing.T, status string) *userLifecycleFixture {
	t.Helper()
	f := &userLifecycleFixture{
		id: uuid.New(), actor: authz.User(uuid.New()),
		relationships: &userRelationshipsFake{}, credentials: &userSessionRevokerFake{},
	}
	f.users = &userRepositoryFake{users: []db.UserRecord{{
		ID: f.id, IdentityProvider: "local", Email: "user@example.test", NormalizedEmail: "user@example.test",
		DisplayName: "Original", Status: status,
	}}}
	var err error
	f.service, err = NewUserService(f.users, &userPasswordFake{}, userAuthorizerFake{}, f.relationships, f.credentials, []string{"local"}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
