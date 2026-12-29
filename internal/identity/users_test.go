package identity

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type userRepositoryFake struct {
	users          []db.UserRecord
	search, status string
	limit, offset  int
}

func (r *userRepositoryFake) CreateExternalIdentityReservation(ctx context.Context, user db.UserRecord) (db.UserRecord, error) {
	return r.CreateUser(ctx, user)
}

func TestEnabledProviderKindsUseProvisioningOrder(t *testing.T) {
	service := UserService{providers: []string{"ldap", "local", "oidc"}}
	if got := service.EnabledProviderKinds(); !slices.Equal(got, []string{"local", "oidc", "ldap"}) {
		t.Fatalf("provisioning providers = %v, want Local, OIDC, LDAP", got)
	}
}

func TestUserCreationRequiresExplicitProviderKind(t *testing.T) {
	repository := &userRepositoryFake{}
	service, err := NewUserService(repository, &userPasswordFake{}, userAuthorizerFake{}, &userRelationshipsFake{}, &userSessionRevokerFake{}, []string{"local"}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateWithProvider(t.Context(), authz.User(uuid.New()), "person@example.test", "Example Person", "", []byte(strings.Repeat("p", 16)))
	if !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("creation without a provider = %v, want invalid user input", err)
	}
	if len(repository.users) != 0 {
		t.Fatal("created a user without an explicit provider")
	}
}

func (r *userRepositoryFake) UserByID(_ context.Context, id uuid.UUID) (db.UserRecord, error) {
	for _, user := range r.users {
		if user.ID == id {
			return user, nil
		}
	}
	return db.UserRecord{}, db.ErrUserNotFound
}

func (r *userRepositoryFake) CreateUser(_ context.Context, user db.UserRecord) (db.UserRecord, error) {
	for _, existing := range r.users {
		if existing.NormalizedEmail == user.NormalizedEmail {
			return db.UserRecord{}, db.ErrUserConflict
		}
	}
	now := time.Now().UTC()
	user.CreatedAt, user.UpdatedAt = now, now
	r.users = append(r.users, user)
	return user, nil
}

func (r *userRepositoryFake) SetUserMustChangePassword(_ context.Context, id uuid.UUID, required bool) error {
	for index := range r.users {
		if r.users[index].ID == id {
			r.users[index].MustChangePassword = required
			return nil
		}
	}
	return db.ErrUserNotFound
}

func (r *userRepositoryFake) ListUsers(_ context.Context, search, status string, limit, offset int) ([]db.UserRecord, int64, error) {
	r.search, r.status, r.limit, r.offset = search, status, limit, offset
	return r.users, int64(len(r.users)), nil
}

func (r *userRepositoryFake) SetLocalUserDisplayName(_ context.Context, id uuid.UUID, displayName string) (db.UserRecord, error) {
	for index := range r.users {
		if r.users[index].ID == id {
			r.users[index].DisplayName = displayName
			return r.users[index], nil
		}
	}
	return db.UserRecord{}, db.ErrUserNotFound
}

func (r *userRepositoryFake) SetUserStatus(_ context.Context, id uuid.UUID, status string, disabledAt *time.Time) (db.UserRecord, error) {
	for index := range r.users {
		if r.users[index].ID == id {
			r.users[index].Status = status
			r.users[index].DisabledAt = disabledAt
			return r.users[index], nil
		}
	}
	return db.UserRecord{}, db.ErrUserNotFound
}

func (r *userRepositoryFake) DeleteUser(_ context.Context, id uuid.UUID) error {
	for index, user := range r.users {
		if user.ID == id {
			r.users = append(r.users[:index], r.users[index+1:]...)
			return nil
		}
	}
	return db.ErrUserNotFound
}

type userPasswordFake struct {
	deleted []string
	created []LocalIdentity
	updated []LocalIdentity
	fail    error
}

func (p *userPasswordFake) Delete(_ context.Context, identity LocalIdentity) error {
	p.deleted = append(p.deleted, identity.Email)
	return p.fail
}

func TestProviderOwnedProfilesCannotBeChangedThroughLocalFacade(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "oidc", ID: id, Email: "same@example.test", NormalizedEmail: "same@example.test", DisplayName: "Federated user", Status: "active"}}}
	passwords := &userPasswordFake{}
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, &userRelationshipsFake{}, &userSessionRevokerFake{}, []string{"local"}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	name := "Local override"
	actor := authz.User(uuid.New())
	operations := map[string]func() error{
		"profile": func() error { _, err := service.UpdateDisplayName(t.Context(), actor, id, name); return err },
		"password reset": func() error {
			return service.ResetPassword(t.Context(), actor, id, []byte("a replacement password"))
		},
	}
	for operation, run := range operations {
		t.Run(operation, func(t *testing.T) {
			if err := run(); !errors.Is(err, ErrProviderManaged) {
				t.Fatalf("provider-owned %s returned %v, want ErrProviderManaged", operation, err)
			}
		})
	}
	disabled, err := service.Disable(t.Context(), actor, id)
	if err != nil || disabled.Status != "disabled" {
		t.Fatalf("external user disable = %+v, %v", disabled, err)
	}
	enabled, err := service.Enable(t.Context(), actor, id)
	if err != nil || enabled.Status != "active" {
		t.Fatalf("external user enable = %+v, %v", enabled, err)
	}
	if len(passwords.created) != 0 {
		t.Fatal("external user lifecycle provisioned local credentials")
	}
	if err := service.changeLocalPassword(t.Context(), repository.users[0], []byte("a replacement password")); !errors.Is(err, ErrProviderManaged) {
		t.Fatalf("self-service password change = %v, want provider ownership rejection", err)
	}
	if len(passwords.updated) != 0 || repository.users[0].DisplayName != "Federated user" || repository.users[0].MustChangePassword {
		t.Fatal("the local facade changed an upstream-owned profile or credential")
	}
}

func (*userPasswordFake) Exists(context.Context, LocalIdentity) (bool, error) { return true, nil }

func (*userPasswordFake) ValidatePassword(password []byte) error {
	return ValidateLocalPassword(password, 12, 72)
}

func (p *userPasswordFake) Create(_ context.Context, identity LocalIdentity, _ []byte) error {
	p.created = append(p.created, identity)
	return p.fail
}

func (p *userPasswordFake) ReplacePassword(_ context.Context, identity LocalIdentity, _ []byte, _ bool) error {
	p.updated = append(p.updated, identity)
	return p.fail
}

type userAuthorizerFake struct {
	err   error
	check func(context.Context) error
}

func (a userAuthorizerFake) RequireGlobalAdministrator(ctx context.Context, _ authz.Principal) error {
	if a.check != nil {
		return a.check(ctx)
	}
	return a.err
}

func TestPasswordResetRechecksAdministrationInsideLock(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{ID: id, IdentityProvider: "local", Email: "person@example.test", Status: "active"}}}
	passwords, revoker := &userPasswordFake{}, &userSessionRevokerFake{}
	authorizer := &userAuthorizerFake{}
	locker := &testPasswordLocker{before: func() { authorizer.err = authz.ErrForbidden }}
	service, err := NewUserService(repository, passwords, authorizer, &userRelationshipsFake{}, revoker, []string{"local"}, locker)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(t.Context(), authz.User(uuid.New()), id, []byte("a replacement password")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("password reset after access was revoked = %v, want forbidden", err)
	}
	if len(passwords.updated) != 0 || repository.users[0].MustChangePassword || revoker.calls != 0 {
		t.Fatal("disabled actor changed credentials or revoked sessions")
	}
}

func newTestUserService(t *testing.T, repository Repository, passwords PasswordManager, authorizer userAuthorizerFake) *UserService {
	t.Helper()
	service, err := NewUserService(repository, passwords, authorizer, &userRelationshipsFake{}, &userSessionRevokerFake{}, []string{"local"}, &testPasswordLocker{})
	if err != nil {
		t.Fatalf("NewUserService() error = %v", err)
	}
	return service
}

func TestUserServiceCreatesAndReturnsLocalUser(t *testing.T) {
	repository := &userRepositoryFake{}
	passwords := &userPasswordFake{}
	service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
	actor := authz.User(uuid.New())
	created, err := service.CreateWithProvider(t.Context(), actor, "admin@example.test", "Administrator", "local", []byte("correct horse battery staple"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.Email != "admin@example.test" || created.Status != "active" || !created.MustChangePassword || created.ID == uuid.Nil {
		t.Fatalf("created user = %+v", created)
	}
	if len(passwords.created) != 1 || passwords.created[0].UserID != created.ID {
		t.Fatalf("created identities = %+v", passwords.created)
	}
	page, err := service.List(t.Context(), actor, "", "", 0, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].ID != created.ID {
		t.Fatalf("List() = %+v, %v, want the created user", page, err)
	}
	got, err := service.Get(t.Context(), actor, created.ID)
	if err != nil || got.ID != created.ID {
		t.Fatalf("Get() = %+v, %v, want the created user", got, err)
	}
}

func TestUserListForwardsNormalizedFiltersAndPagination(t *testing.T) {
	repository := &userRepositoryFake{}
	service := newTestUserService(t, repository, &userPasswordFake{}, userAuthorizerFake{})
	actor := authz.User(uuid.New())
	query := strings.Repeat("界", MaxUserSearchLength)
	page, err := service.List(t.Context(), actor, " "+query+" ", "disabled", 0, 7)
	if err != nil || repository.search != query || repository.status != "disabled" || repository.limit != DefaultUserPageSize || repository.offset != 7 {
		t.Fatalf("list arguments = %+v, %v", repository, err)
	}
	if page.Limit != DefaultUserPageSize || page.Offset != 7 {
		t.Fatalf("page = %+v, want the effective pagination", page)
	}
	if _, err := service.List(t.Context(), actor, "", db.IdentityStatusDeleting, 3, 0); err != nil || repository.status != db.IdentityStatusDeleting || repository.limit != 3 {
		t.Fatalf("list deleting users = %+v, %v", repository, err)
	}
}

func TestUserReadsRejectInvalidInput(t *testing.T) {
	repository := &userRepositoryFake{}
	service := newTestUserService(t, repository, &userPasswordFake{}, userAuthorizerFake{})
	if _, err := service.Get(t.Context(), authz.User(uuid.New()), uuid.Nil); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("Get with an empty user ID = %v, want invalid input", err)
	}
	for _, input := range []struct {
		search, status string
		offset         int
	}{
		{"", "pending", 0},
		{strings.Repeat("界", MaxUserSearchLength+1), "", 0},
		{"Person\x00Name", "", 0},
		{"Person\xffName", "", 0},
		{"", "", math.MaxInt32 + 1},
	} {
		_, err := service.List(t.Context(), authz.User(uuid.New()), input.search, input.status, 50, input.offset)
		if !errors.Is(err, ErrInvalidUserInput) || repository.limit != 0 {
			t.Errorf("List(%+v) = %v, want invalid input before reading users", input, err)
		}
	}
}

func TestUserServiceCreateLeavesUserDisabledWhenDexFails(t *testing.T) {
	repository := &userRepositoryFake{}
	service := newTestUserService(t, repository, &userPasswordFake{fail: ErrPasswordUnavailable}, userAuthorizerFake{})
	_, err := service.CreateWithProvider(t.Context(), authz.User(uuid.New()), "admin@example.test", "Administrator", "local", []byte("correct horse battery staple"))
	if !errors.Is(err, ErrUserProvisioning) || len(repository.users) != 1 || repository.users[0].Status != "disabled" {
		t.Fatalf("failed Dex creation did not retain a disabled user: %v", err)
	}
}

func TestUserServiceCreateRejectsNormalizedEmailDuplicate(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", ID: id, NormalizedEmail: "admin@example.test"}}}
	service := newTestUserService(t, repository, &userPasswordFake{}, userAuthorizerFake{})
	if _, err := service.CreateWithProvider(t.Context(), authz.User(uuid.New()), "ADMIN@example.test", "Other", "local", []byte("correct horse battery staple")); !errors.Is(err, ErrUserExists) {
		t.Fatalf("Create() error = %v, want ErrUserExists", err)
	}
}

func TestUserReadsRequireSystemAuthorization(t *testing.T) {
	service := newTestUserService(t, &userRepositoryFake{}, &userPasswordFake{}, userAuthorizerFake{err: authz.ErrForbidden})
	actor := authz.User(uuid.New())
	if _, err := service.List(t.Context(), actor, "", "", 0, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("List() error = %v, want ErrForbidden", err)
	}
	if _, err := service.Get(t.Context(), actor, uuid.New()); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Get() error = %v, want ErrForbidden", err)
	}
}

func TestUserCreationChecksAdministratorBeforeProviderAvailability(t *testing.T) {
	for _, test := range []struct {
		access error
		want   error
	}{
		{authz.ErrForbidden, authz.ErrForbidden},
		{nil, ErrProviderUnavailable},
	} {
		service := newTestUserService(t, &userRepositoryFake{}, &userPasswordFake{}, userAuthorizerFake{err: test.access})
		service.providers = []string{"oidc"}
		_, err := service.CreateWithProvider(t.Context(), authz.User(uuid.New()), "user@example.test", "User", "local", []byte(uuid.NewString()))
		if !errors.Is(err, test.want) {
			t.Errorf("local creation on a provider-only installation = %v, want %v", err, test.want)
		}
	}
}

func TestUserServiceDisplayNameUpdateDoesNotNeedDex(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", ID: id, Email: "old@example.test", NormalizedEmail: "old@example.test", DisplayName: "Old"}}}
	service := newTestUserService(t, repository, &userPasswordFake{fail: ErrPasswordUnavailable}, userAuthorizerFake{})
	display := "New"
	updated, err := service.UpdateDisplayName(t.Context(), authz.User(uuid.New()), id, display)
	if err != nil || updated.DisplayName != display || updated.Email != "old@example.test" {
		t.Fatalf("UpdateDisplayName() = %+v, %v; want updated display name while Dex is unavailable", updated, err)
	}
}

func TestUserServiceResetPasswordKeepsChangeRequiredOnReplacementFailure(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User"}}}
	service := newTestUserService(t, repository, &userPasswordFake{fail: ErrPasswordUnavailable}, userAuthorizerFake{})
	if err := service.ResetPassword(t.Context(), authz.User(uuid.New()), id, []byte("correct horse battery staple")); !errors.Is(err, ErrUserProvisioning) {
		t.Fatalf("failed ResetPassword() error = %v, want ErrUserProvisioning", err)
	}
	if !repository.users[0].MustChangePassword {
		t.Fatal("failed Dex reset cleared the change requirement")
	}
}

func TestUserNamesRejectNULBeforeWriting(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{ID: id, DisplayName: "Person", IdentityProvider: "local", Status: "active"}}}
	passwords := &userPasswordFake{}
	service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
	actor := authz.User(uuid.New())
	const name = "Person\x00Name"
	if _, err := service.CreateWithProvider(t.Context(), actor, "other@example.test", name, "local", []byte(uuid.NewString())); !errors.Is(err, ErrInvalidUserInput) {
		t.Errorf("create with NUL in name = %v", err)
	}
	if _, err := service.UpdateDisplayName(t.Context(), actor, id, name); !errors.Is(err, ErrInvalidUserInput) {
		t.Errorf("rename with NUL in name = %v", err)
	}
	if len(repository.users) != 1 || repository.users[0].DisplayName != "Person" || len(passwords.created) != 0 {
		t.Fatal("invalid text changed a directory profile or Dex identity")
	}
}
