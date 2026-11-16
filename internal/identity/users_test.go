package identity

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type userRepositoryFake struct {
	connectorIDs []string
	users        []db.UserRecord
	deleteCalls  []uuid.UUID
	deleteErr    error
}

func (r *userRepositoryFake) CreateExternalIdentityReservation(ctx context.Context, user db.UserRecord, connectorIDs []string) (db.UserRecord, error) {
	r.connectorIDs = append([]string(nil), connectorIDs...)
	return r.CreateUser(ctx, user)
}

func TestExternalUserReservationCoversEveryConnectorOfSelectedKind(t *testing.T) {
	repository := &userRepositoryFake{}
	service, err := NewUserService(repository, &userPasswordFake{}, userAuthorizerFake{}, newUserRelationshipsFake(), &userSessionRevokerFake{}, []Provider{
		{ID: "oidc-second", Kind: "oidc"},
		{ID: "ldap-main", Kind: "ldap"},
		{ID: "oidc-first", Kind: "oidc"},
	}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	user, err := service.CreateWithProvider(t.Context(), authz.User(uuid.NewString()), "person@example.test", "Example Person", "oidc", nil)
	if err != nil {
		t.Fatalf("CreateWithProvider() error = %v", err)
	}
	if user.IdentityProvider != "" || user.IdentityProviderKind != "oidc" {
		t.Fatalf("initial reservation source = (%q, %q), want an unbound OIDC identity", user.IdentityProvider, user.IdentityProviderKind)
	}
	want := []string{"oidc-second", "oidc-first"}
	if len(repository.connectorIDs) != len(want) {
		t.Fatalf("reserved connector IDs = %v, want %v", repository.connectorIDs, want)
	}
	for i := range want {
		if repository.connectorIDs[i] != want[i] {
			t.Fatalf("reserved connector IDs = %v, want %v", repository.connectorIDs, want)
		}
	}
}

func TestUserCreationRequiresExplicitProviderKind(t *testing.T) {
	repository := &userRepositoryFake{}
	service, err := NewUserService(repository, &userPasswordFake{}, userAuthorizerFake{}, newUserRelationshipsFake(), &userSessionRevokerFake{}, []Provider{
		{ID: "local", Kind: "local"},
	}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateWithProvider(t.Context(), authz.User(uuid.NewString()), "person@example.test", "Example Person", "", []byte(strings.Repeat("p", 16)))
	if !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("creation without a provider = %v, want invalid user input", err)
	}
	if len(repository.users) != 0 {
		t.Fatal("created a user without an explicit provider")
	}
}

func (r *userRepositoryFake) CountUsers(context.Context) (int64, error) {
	return int64(len(r.users)), nil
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
	filtered := make([]db.UserRecord, 0, len(r.users))
	for _, user := range r.users {
		matchesSearch := search == "" || strings.Contains(strings.ToLower(user.Email), strings.ToLower(search)) || strings.Contains(strings.ToLower(user.DisplayName), strings.ToLower(search))
		matchesStatus := status == "" || user.Status == status
		if matchesSearch && matchesStatus {
			filtered = append(filtered, user)
		}
	}
	if offset >= len(filtered) {
		return nil, int64(len(filtered)), nil
	}
	end := offset + limit
	if end > len(filtered) {
		end = len(filtered)
	}
	return append([]db.UserRecord(nil), filtered[offset:end]...), int64(len(filtered)), nil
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
	r.deleteCalls = append(r.deleteCalls, id)
	if r.deleteErr != nil {
		return r.deleteErr
	}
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
	if p.fail != nil {
		return p.fail
	}
	p.deleted = append(p.deleted, identity.Email)
	return nil
}

func TestProviderOwnedProfilesCannotBeChangedThroughLocalFacade(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProviderKind: "oidc", ID: id, Email: "same@example.test", NormalizedEmail: "same@example.test", DisplayName: "Federated user", Status: "active", IdentityProvider: "corporate"}}}
	passwords := &userPasswordFake{}
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, newUserRelationshipsFake(), &userSessionRevokerFake{}, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	name := "Local override"
	actor := authz.User(uuid.NewString())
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
	change, err := NewPasswordChangeService(repository, passwords, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	if err := change.Change(t.Context(), []byte("a replacement password"), testSessionFor(repository.users[0])); !errors.Is(err, ErrProviderManaged) {
		t.Fatalf("self-service password change = %v, want provider ownership rejection", err)
	}
	if len(passwords.updated) != 0 || repository.users[0].DisplayName != "Federated user" || repository.users[0].MustChangePassword {
		t.Fatal("the local facade changed an upstream-owned profile or credential")
	}
}

func (p *userPasswordFake) SetEnabled(context.Context, LocalIdentity, bool) error { return nil }

func (p *userPasswordFake) ValidatePassword(password []byte) error {
	if len(password) < 12 || len(password) > 72 {
		return ErrInvalidPassword
	}
	return nil
}

func (p *userPasswordFake) Create(_ context.Context, identity LocalIdentity, _ []byte) error {
	if p.fail != nil {
		return p.fail
	}
	p.created = append(p.created, identity)
	return nil
}

func (p *userPasswordFake) ReplacePassword(_ context.Context, identity LocalIdentity, _ []byte) error {
	if p.fail != nil {
		return p.fail
	}
	p.updated = append(p.updated, identity)
	return nil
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

type userPrincipalActivityFake struct{ enabled bool }

func (s *userPrincipalActivityFake) PrincipalEnabled(context.Context, authz.Principal) (bool, error) {
	return s.enabled, nil
}

type userAdministrationChecker struct{}

func (*userAdministrationChecker) Check(context.Context, authz.Principal, authz.Relation, authz.Resource) (bool, error) {
	return true, nil
}

func (*userAdministrationChecker) CheckZone(context.Context, authz.Principal, authz.Relation, string, authz.ZoneTarget) (bool, error) {
	return true, nil
}

func unavailableTestCredential(context.Context, uuid.UUID) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

func TestUserAdministrationRejectsActorsDisabledBeforeMutationLock(t *testing.T) {
	for _, actor := range []authz.Principal{authz.User(uuid.NewString()), authz.ServiceAccount(uuid.NewString())} {
		t.Run(string(actor.Kind), func(t *testing.T) {
			id := uuid.New()
			repository := &userRepositoryFake{users: []db.UserRecord{{ID: id, Email: "person@example.test", Status: "active", IdentityProvider: "local"}}}
			passwords := &userPasswordFake{}
			activity := &userPrincipalActivityFake{enabled: true}
			locker := &testPasswordLocker{before: func() { activity.enabled = false }}
			authorizer, err := authz.NewRequestAuthorizer(&userAdministrationChecker{}, activity, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			revoker := &userSessionRevokerFake{}
			service, err := NewUserService(repository, passwords, authorizer, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, locker)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.ResetPassword(t.Context(), actor, id, []byte("a replacement password")); !errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("password reset after actor disable = %v, want forbidden", err)
			}
			if len(passwords.updated) != 0 || repository.users[0].MustChangePassword || revoker.calls != 0 {
				t.Fatal("disabled actor changed credentials or revoked sessions")
			}
		})
	}
}

type userSessionRevokerFake struct {
	before  func(context.Context, uuid.UUID) error
	calls   int
	deleted []uuid.UUID
	err     error
}

func (r *userSessionRevokerFake) DeleteUserCredentials(ctx context.Context, user db.UserRecord) error {
	id := user.ID
	if r.before != nil {
		if err := r.before(ctx, id); err != nil {
			return err
		}
	}
	r.deleted = append(r.deleted, id)
	return r.err
}

func TestUserDeletionCleansCredentialsBeforeRemovingTheDirectoryRecord(t *testing.T) {
	for _, provider := range []string{"local", "oidc"} {
		t.Run(provider, func(t *testing.T) {
			id := uuid.New()
			repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProviderKind: provider, ID: id, Email: "delete@example.test", Status: "active", IdentityProvider: provider}}}
			passwords := &userPasswordFake{}
			revoker := &userSessionRevokerFake{}
			locked := false
			checks := 0
			locker := &testPasswordLocker{before: func() { locked = true }}
			authorizer := userAuthorizerFake{check: func(context.Context) error {
				if !locked {
					t.Fatal("user deletion authorized before acquiring its lock")
				}
				checks++
				return nil
			}}
			service, err := NewUserService(repository, passwords, authorizer, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, locker)
			if err != nil {
				t.Fatal(err)
			}
			if err := service.Delete(t.Context(), authz.User(uuid.NewString()), id); err != nil {
				t.Fatal(err)
			}
			if checks != 1 {
				t.Fatalf("deletion performed %d authorization checks; want one", checks)
			}
			if _, err := repository.UserByID(t.Context(), id); !errors.Is(err, db.ErrUserNotFound) {
				t.Fatal("deleted user remains available")
			}
			if len(revoker.deleted) != 1 || revoker.deleted[0] != id {
				t.Fatal("user credentials were not deleted")
			}
			want := 0
			if provider == "local" {
				want = 1
			}
			if len(passwords.deleted) != want {
				t.Fatal("password cleanup did not respect provider ownership")
			}
		})
	}
}

func TestUserDeletionFailsClosedAndCanBeRetried(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProviderKind: "local", ID: id, Email: "delete@example.test", Status: "active", IdentityProvider: "local"}}}
	failure := errors.New("credential cleanup failed")
	revoker := &userSessionRevokerFake{err: failure}
	service, err := NewUserService(repository, &userPasswordFake{}, userAuthorizerFake{}, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.NewString())
	if err := service.Delete(t.Context(), actor, id); !errors.Is(err, failure) {
		t.Fatal("cleanup failure was hidden", err)
	}
	retained, err := repository.UserByID(t.Context(), id)
	if err != nil || retained.Status != db.IdentityStatusDeleting {
		t.Fatal("partial deletion did not retain a disabled retryable user", err)
	}
	revoker.err = nil
	if err := service.Delete(t.Context(), actor, id); err != nil {
		t.Fatal("deletion could not be retried", err)
	}
}

func (r *userSessionRevokerFake) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	if r.before != nil {
		if err := r.before(ctx, user.ID); err != nil {
			return err
		}
	}
	r.calls++
	return r.err
}

func newTestUserService(t *testing.T, repository Repository, passwords PasswordManager, authorizer userAuthorizerFake) *UserService {
	t.Helper()
	service, err := NewUserService(repository, passwords, authorizer, newUserRelationshipsFake(), &userSessionRevokerFake{}, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatalf("NewUserService() error = %v", err)
	}
	return service
}

func TestUserServiceCreateListAndGetUsesSanitizedRepositoryRecords(t *testing.T) {
	repository := &userRepositoryFake{}
	passwords := &userPasswordFake{}
	service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
	actor := authz.User("admin")
	created, err := service.CreateWithProvider(context.Background(), actor, "admin@example.test", "Administrator", "local", []byte("correct horse battery staple"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.Email != "admin@example.test" || created.Status != "active" || !created.MustChangePassword || created.ID == uuid.Nil {
		t.Fatalf("created user = %+v", created)
	}
	if len(passwords.created) != 1 || passwords.created[0].UserID != created.ID.String() {
		t.Fatalf("created identities = %+v", passwords.created)
	}
	page, err := service.List(context.Background(), actor, "ADMIN", "", 0, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Limit != DefaultUserPageSize {
		t.Fatalf("List() = %+v, %v", page, err)
	}
	got, err := service.Get(context.Background(), actor, created.ID)
	if err != nil || got.ID != created.ID {
		t.Fatalf("Get() = %+v, %v", got, err)
	}
}

func TestUserServiceListValidatesAndFiltersStatus(t *testing.T) {
	repository := &userRepositoryFake{users: []db.UserRecord{
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "active@example.test", DisplayName: "Active", Status: "active"},
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "disabled@example.test", DisplayName: "Disabled", Status: "disabled"},
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "deleting@example.test", DisplayName: "Deleting", Status: db.IdentityStatusDeleting},
	}}
	service := newTestUserService(t, repository, &userPasswordFake{}, userAuthorizerFake{})
	page, err := service.List(context.Background(), authz.User("admin"), "", "disabled", 0, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Status != "disabled" {
		t.Fatalf("List(disabled) = %+v, %v", page, err)
	}
	page, err = service.List(t.Context(), authz.User("admin"), "", db.IdentityStatusDeleting, 0, 0)
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Status != db.IdentityStatusDeleting {
		t.Fatalf("List(deleting) = %+v, %v", page, err)
	}
	if _, err := service.List(context.Background(), authz.User("admin"), "", "pending", 0, 0); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("List(invalid status) error = %v, want ErrInvalidUserInput", err)
	}
}

func TestUserServiceListUsesUnicodeSearchLength(t *testing.T) {
	service := newTestUserService(t, &userRepositoryFake{}, &userPasswordFake{}, userAuthorizerFake{})
	actor := authz.User("admin")
	if _, err := service.List(context.Background(), actor, strings.Repeat("界", MaxUserSearchLength), "", 0, 0); err != nil {
		t.Fatalf("List(multibyte search at limit) error = %v, want nil", err)
	}
	if _, err := service.List(context.Background(), actor, strings.Repeat("界", MaxUserSearchLength+1), "", 0, 0); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("List(multibyte search over limit) error = %v, want ErrInvalidUserInput", err)
	}
}

func TestUserServiceListRejectsOffsetsThatOverflowDatabasePagination(t *testing.T) {
	service := newTestUserService(t, &userRepositoryFake{}, &userPasswordFake{}, userAuthorizerFake{})
	if _, err := service.List(context.Background(), authz.User("admin"), "", "", 0, math.MaxInt32+1); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("List(overflowing offset) error = %v, want ErrInvalidUserInput", err)
	}
}

func TestUserServiceCreateLeavesUserDisabledWhenDexFails(t *testing.T) {
	repository := &userRepositoryFake{}
	service := newTestUserService(t, repository, &userPasswordFake{fail: ErrPasswordUnavailable}, userAuthorizerFake{})
	_, err := service.CreateWithProvider(t.Context(), authz.User("admin"), "admin@example.test", "Administrator", "local", []byte("correct horse battery staple"))
	if !errors.Is(err, ErrUserProvisioning) || len(repository.users) != 1 || repository.users[0].Status != "disabled" {
		t.Fatalf("failed Dex creation did not retain a disabled user: %v", err)
	}
}

func TestUserServiceCreateRejectsNormalizedEmailDuplicate(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, NormalizedEmail: "admin@example.test"}}}
	service := newTestUserService(t, repository, &userPasswordFake{}, userAuthorizerFake{})
	if _, err := service.CreateWithProvider(context.Background(), authz.User("admin"), "ADMIN@example.test", "Other", "local", []byte("correct horse battery staple")); !errors.Is(err, ErrUserExists) {
		t.Fatalf("Create() error = %v, want ErrUserExists", err)
	}
}

func TestUserServiceRequiresSystemAuthorization(t *testing.T) {
	repository := &userRepositoryFake{}
	service := newTestUserService(t, repository, &userPasswordFake{}, userAuthorizerFake{err: authz.ErrForbidden})
	if _, err := service.List(context.Background(), authz.User("viewer"), "", "", 0, 0); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("List() error = %v, want ErrForbidden", err)
	}
	if _, err := service.CreateWithProvider(context.Background(), authz.User("viewer"), "user@example.test", "User", "local", []byte("correct horse battery staple")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("Create() error = %v, want ErrForbidden", err)
	}
}

func TestUserServiceDisplayNameUpdateDoesNotNeedDex(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "old@example.test", NormalizedEmail: "old@example.test", DisplayName: "Old"}}}
	service := newTestUserService(t, repository, &userPasswordFake{fail: ErrPasswordUnavailable}, userAuthorizerFake{})
	display := "New"
	updated, err := service.UpdateDisplayName(t.Context(), authz.User("admin"), id, display)
	if err != nil || updated.DisplayName != display || updated.Email != "old@example.test" {
		t.Fatalf("UpdateDisplayName() = %+v, %v; want updated display name while Dex is unavailable", updated, err)
	}
}

func TestUserServiceResetPasswordKeepsChangeRequiredOnReplacementFailure(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User"}}}
	passwords := &userPasswordFake{}
	service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
	err := service.ResetPassword(context.Background(), authz.User("admin"), id, []byte("correct horse battery staple"))
	if err != nil || !repository.users[0].MustChangePassword {
		t.Fatalf("ResetPassword() error = %v, must-change gate = %t", err, repository.users[0].MustChangePassword)
	}

	failingPasswords := &userPasswordFake{fail: errors.New("dex unavailable")}
	secondRepository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User"}}}
	secondService := newTestUserService(t, secondRepository, failingPasswords, userAuthorizerFake{})
	if err := secondService.ResetPassword(context.Background(), authz.User("admin"), id, []byte("correct horse battery staple")); !errors.Is(err, ErrUserProvisioning) {
		t.Fatalf("failed ResetPassword() error = %v, want ErrUserProvisioning", err)
	}
	if !secondRepository.users[0].MustChangePassword {
		t.Fatal("failed Dex reset cleared the change requirement")
	}
}

func newLifecycleUserService(t *testing.T, repository *userRepositoryFake, relationships UserRelationships, revoker *userSessionRevokerFake) *UserService {
	t.Helper()
	service, err := NewUserService(repository, &userPasswordFake{}, userAuthorizerFake{}, relationships, revoker, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatalf("NewUserService() error = %v", err)
	}
	return service
}

func TestUserServiceDisableRevokesSessionsAndIsIdempotent(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User", Status: "active"}}}
	relationships := newUserRelationshipsFake()
	revoker := &userSessionRevokerFake{}
	service := newLifecycleUserService(t, repository, relationships, revoker)
	user, err := service.Disable(context.Background(), authz.User("admin"), id)
	if err != nil || user.Status != "disabled" || revoker.calls != 1 {
		t.Fatalf("Disable() = %+v, %v; revocations=%d", user, err, revoker.calls)
	}
	if _, err := service.Disable(context.Background(), authz.User("admin"), id); err != nil {
		t.Fatalf("idempotent Disable() error = %v", err)
	}
	if revoker.calls != 2 {
		t.Fatalf("idempotent Disable() revocation calls = %d", revoker.calls)
	}
}

func TestUserServiceEnableRevokesSessionsBeforeReenabling(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User", Status: "disabled"}}}
	relationships := newUserRelationshipsFake()
	revoker := &userSessionRevokerFake{}
	service := newLifecycleUserService(t, repository, relationships, revoker)
	user, err := service.Enable(context.Background(), authz.User("admin"), id)
	if err != nil || user.Status != "active" || revoker.calls != 1 {
		t.Fatalf("Enable() = %+v, %v; revocations=%d", user, err, revoker.calls)
	}
	if _, err := service.Enable(context.Background(), authz.User("admin"), id); err != nil {
		t.Fatalf("idempotent Enable() error = %v", err)
	}
	if revoker.calls != 1 {
		t.Fatalf("idempotent Enable() repeated revocation = %d", revoker.calls)
	}
}

func TestUserServiceRejectsChangesWhileDeletionIsInProgress(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{ID: id, IdentityProvider: "local", Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "Original", Status: db.IdentityStatusDeleting}}}
	relationships := newUserRelationshipsFake()
	revoker := &userSessionRevokerFake{}
	service := newLifecycleUserService(t, repository, relationships, revoker)
	if _, err := service.Enable(t.Context(), authz.User("admin"), id); !errors.Is(err, ErrUserDeleting) {
		t.Fatalf("Enable() = %v, want deletion conflict", err)
	}
	name := "Updated"
	if _, err := service.UpdateDisplayName(t.Context(), authz.User("admin"), id, name); !errors.Is(err, ErrUserDeleting) {
		t.Errorf("profile update during deletion = %v, want conflict", err)
	}
	if err := service.ResetPassword(t.Context(), authz.User("admin"), id, []byte(uuid.NewString())); !errors.Is(err, ErrUserDeleting) {
		t.Errorf("password reset during deletion = %v, want conflict", err)
	}
	if _, err := service.Disable(t.Context(), authz.User("admin"), id); !errors.Is(err, ErrUserDeleting) {
		t.Errorf("disable during deletion = %v, want conflict", err)
	}
	if repository.users[0].Status != db.IdentityStatusDeleting || revoker.calls != 0 {
		t.Fatal("enabling a user being deleted changed its state or credentials")
	}
}

func TestUserServiceEnableLeavesUserDisabledWhenSessionRevocationFails(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User", Status: "disabled"}}}
	relationships := newUserRelationshipsFake()
	revoker := &userSessionRevokerFake{err: db.ErrQuery}
	service := newLifecycleUserService(t, repository, relationships, revoker)
	if _, err := service.Enable(context.Background(), authz.User("admin"), id); !errors.Is(err, db.ErrQuery) {
		t.Fatalf("Enable() error = %v, want db.ErrQuery", err)
	}
	if repository.users[0].Status != "disabled" {
		t.Fatalf("failed session revocation changed state: user=%+v", repository.users[0])
	}
}

func TestUserServiceDisableLeavesUserDisabledWhenSessionRevocationFails(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User", Status: "active"}}}
	relationships := newUserRelationshipsFake()
	revoker := &userSessionRevokerFake{err: db.ErrQuery}
	service := newLifecycleUserService(t, repository, relationships, revoker)
	if _, err := service.Disable(context.Background(), authz.User("admin"), id); !errors.Is(err, db.ErrQuery) {
		t.Fatalf("Disable() error = %v, want db.ErrQuery", err)
	}
	if repository.users[0].Status != "disabled" {
		t.Fatal("session revocation failure re-enabled user; disabled status is required to fail closed")
	}
}

func TestUserServiceDisableRetriesFailedRevocation(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "user@example.test", NormalizedEmail: "user@example.test", DisplayName: "User", Status: "active"}}}
	relationships := newUserRelationshipsFake()
	revoker := &userSessionRevokerFake{err: db.ErrQuery}
	service := newLifecycleUserService(t, repository, relationships, revoker)
	if _, err := service.Disable(t.Context(), authz.User("admin"), id); !errors.Is(err, db.ErrQuery) {
		t.Fatal("initial disable must report failed session cleanup")
	}
	revoker.err = nil
	user, err := service.Disable(t.Context(), authz.User("admin"), id)
	if err != nil || user.Status != "disabled" {
		t.Fatal("retry did not preserve the disabled identity")
	}
	if revoker.calls != 2 {
		t.Fatalf("retry revocation calls = %d, want 2", revoker.calls)
	}
}

func (r *userRepositoryFake) PrincipalEnabled(ctx context.Context, principal authz.Principal) (bool, error) {
	id, err := uuid.Parse(principal.ID)
	if err != nil {
		return false, err
	}
	user, err := r.UserByID(ctx, id)
	return user.Status == "active", err
}

func TestUserTextRejectsInvalidInput(t *testing.T) {
	for _, input := range []struct{ operation, text string }{
		{"create", "Person\x00Name"},
		{"update display name", "Person\x00Name"},
		{"search NUL", "Person\x00Name"},
		{"search invalid UTF-8", "Person\xffName"},
	} {
		t.Run(input.operation, func(t *testing.T) {
			id := uuid.New()
			repository := &userRepositoryFake{users: []db.UserRecord{{ID: id, Email: "person@example.test", NormalizedEmail: "person@example.test", DisplayName: "Person", IdentityProvider: "local", Status: "active"}}}
			passwords := &userPasswordFake{}
			service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
			actor, text := authz.User("administrator"), input.text
			var err error
			switch input.operation {
			case "create":
				_, err = service.CreateWithProvider(t.Context(), actor, "other@example.test", text, "local", []byte("correct horse battery staple"))
			case "update display name":
				_, err = service.UpdateDisplayName(t.Context(), actor, id, text)
			case "search NUL", "search invalid UTF-8":
				_, err = service.List(t.Context(), actor, text, "", 50, 0)
			}
			if !errors.Is(err, ErrInvalidUserInput) {
				t.Fatalf("%s = %v, want invalid user input", input.operation, err)
			}
			if len(repository.users) != 1 || repository.users[0].DisplayName != "Person" || len(passwords.updated) != 0 {
				t.Fatal("invalid text changed a directory profile or Dex identity")
			}
		})
	}
}

func TestAdministratorSignInRespectsConnectorBinding(t *testing.T) {
	providers := []Provider{{ID: "replacement", Kind: "oidc"}, {ID: "directory", Kind: "ldap"}}
	for _, test := range []struct {
		connector string
		kind      string
		want      bool
	}{
		{connector: "local", kind: "local"},
		{connector: "previous", kind: "oidc"},
		{connector: "replacement", kind: "oidc", want: true},
		{connector: "directory", kind: "ldap", want: true},
		{kind: "oidc", want: true},
		{kind: "ldap", want: true},
	} {
		user := db.UserRecord{IdentityProvider: test.connector, IdentityProviderKind: test.kind}
		if got := allowsSignIn(providers, user); got != test.want {
			t.Errorf("sign-in availability for provider %q of kind %q = %v, want %v", test.connector, test.kind, got, test.want)
		}
	}
}

func (c *userAdministrationChecker) EffectiveZoneRole(context.Context, authz.Principal, string, authz.ZoneTarget) (authz.Relation, error) {
	return "", nil
}
