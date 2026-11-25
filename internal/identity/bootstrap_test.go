package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

type bootstrapState struct {
	values     map[string][]byte
	loadErrors map[string]error
}

func (s *bootstrapState) LoadStates(_ context.Context, keys ...string) (map[string][]byte, error) {
	values := make(map[string][]byte)
	for _, key := range keys {
		if err := s.loadErrors[key]; err != nil {
			return nil, err
		}
		if value, ok := s.values[key]; ok {
			values[key] = slices.Clone(value)
		}
	}
	return values, nil
}

func (s *bootstrapState) SaveState(_ context.Context, key string, value []byte) error {
	s.values[key] = append([]byte(nil), value...)
	return nil
}

type bootstrapUsers struct {
	users []db.UserRecord
}

func (u *bootstrapUsers) UserByID(_ context.Context, id uuid.UUID) (db.UserRecord, error) {
	for _, user := range u.users {
		if user.ID == id {
			return user, nil
		}
	}
	return db.UserRecord{}, db.ErrUserNotFound
}

func (u *bootstrapUsers) CreateUser(_ context.Context, user db.UserRecord) (db.UserRecord, error) {
	u.users = append(u.users, user)
	return user, nil
}

func (u *bootstrapUsers) SetUserMustChangePassword(_ context.Context, id uuid.UUID, required bool) error {
	for index := range u.users {
		if u.users[index].ID == id {
			u.users[index].MustChangePassword = required
			return nil
		}
	}
	return db.ErrUserNotFound
}

func (u *bootstrapUsers) SetUserStatus(_ context.Context, id uuid.UUID, status string, disabledAt *time.Time) (db.UserRecord, error) {
	for index := range u.users {
		if u.users[index].ID == id {
			u.users[index].Status = status
			u.users[index].DisabledAt = disabledAt
			return u.users[index], nil
		}
	}
	return db.UserRecord{}, db.ErrUserNotFound
}

type bootstrapEnvironments struct {
	environments []db.EnvironmentRecord
}

func (t *bootstrapEnvironments) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	for _, environment := range t.environments {
		if environment.ID == id {
			return environment, nil
		}
	}
	return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
}

func (t *bootstrapEnvironments) CreateEnvironment(_ context.Context, environment db.EnvironmentRecord) (db.EnvironmentRecord, error) {
	t.environments = append(t.environments, environment)
	return environment, nil
}

type bootstrapPasswords struct {
	identities []LocalIdentity
	fail       bool
}

func (p *bootstrapPasswords) Exists(_ context.Context, identity LocalIdentity) (bool, error) {
	for _, existing := range p.identities {
		if existing.Email == identity.Email && existing.UserID == identity.UserID {
			return true, nil
		}
	}
	return false, nil
}

func (p *bootstrapPasswords) Create(_ context.Context, identity LocalIdentity, _ []byte) error {
	if p.fail {
		p.fail = false
		return errors.New("identity dependency failed")
	}
	p.identities = append(p.identities, identity)
	return nil
}

type bootstrapRelationships struct {
	relationships []authz.Relationship
}

func (r *bootstrapRelationships) GrantInitialAccess(_ context.Context, environmentID uuid.UUID, principals []authz.Principal) error {
	for _, principal := range principals {
		r.relationships = append(r.relationships,
			authz.Relationship{Principal: principal, Relation: authz.RelationAdmin, Resource: authz.System()},
			authz.Relationship{Principal: principal, Relation: authz.RelationOwner, Resource: authz.Environment(environmentID)},
		)
	}
	return nil
}

func (r *bootstrapRelationships) Check(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) (bool, error) {
	for _, relationship := range r.relationships {
		if relationship.Principal == principal && relationship.Relation == relation && relationship.Resource == resource {
			return true, nil
		}
	}
	return false, nil
}

type bootstrapLocker struct{}

func (bootstrapLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

type bootstrapTestStore struct {
	*bootstrapUsers
	*bootstrapEnvironments
	*bootstrapMachines
	*bootstrapState
	locking.Locker
}

func (s bootstrapTestStore) BootstrapConflicts(_ context.Context, userID, accountID, environmentID uuid.UUID) (bool, bool, error) {
	otherIdentities := slices.ContainsFunc(s.users, func(user db.UserRecord) bool { return userID == uuid.Nil || user.ID != userID })
	for other := range s.accounts {
		otherIdentities = otherIdentities || accountID == uuid.Nil || other != accountID
	}
	otherEnvironments := slices.ContainsFunc(s.environments, func(environment db.EnvironmentRecord) bool {
		return environmentID == uuid.Nil || environment.ID != environmentID
	})
	return otherIdentities, otherEnvironments, nil
}

type bootstrapTestAuthority struct {
	*bootstrapPasswords
	*bootstrapMachines
}

type blockingBootstrapLocker struct{}

func (blockingBootstrapLocker) Lock(ctx context.Context, _ func(context.Context) error) error {
	<-ctx.Done()
	return ctx.Err()
}

type lateBootstrapLocker struct{}

func (lateBootstrapLocker) Lock(_ context.Context, _ func(context.Context) error) error {
	time.Sleep(20 * time.Millisecond)
	return nil
}

func newBootstrapper(t *testing.T, users *bootstrapUsers, environments *bootstrapEnvironments, passwords *bootstrapPasswords, relationships *bootstrapRelationships, state *bootstrapState) *Bootstrapper {
	t.Helper()
	machines := &bootstrapMachines{}
	store := bootstrapTestStore{users, environments, machines, state, bootstrapLocker{}}
	bootstrap, err := NewBootstrapper(store, bootstrapTestAuthority{passwords, machines}, relationships, config.BootstrapConfig{
		AdminEmail:       "Admin@Example.Test",
		AdminDisplayName: "Administrator",
		EnvironmentName:  "Default",
	}, []byte("correct horse battery staple"), nil, time.Minute, []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap
}

func restartBootstrapper(t *testing.T, initial *Bootstrapper, cfg config.BootstrapConfig, password, secret []byte) *Bootstrapper {
	t.Helper()
	bootstrap, err := NewBootstrapper(initial.store, initial.authority, initial.relationships, cfg, password, secret, initial.startupTimeout, initial.providers)
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap
}

func TestBootstrapperCreatesInitialIdentityEnvironmentAndRelationships(t *testing.T) {
	users := &bootstrapUsers{}
	environments := &bootstrapEnvironments{}
	passwords := &bootstrapPasswords{}
	relationships := &bootstrapRelationships{}
	state := &bootstrapState{values: make(map[string][]byte)}
	bootstrap := newBootstrapper(t, users, environments, passwords, relationships, state)
	if err := bootstrap.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	if len(users.users) != 1 || len(environments.environments) != 1 || len(passwords.identities) != 1 || len(relationships.relationships) != 2 {
		t.Fatalf("bootstrap state = users %d, environments %d, identities %d, relationships %d; want 1,1,1,2", len(users.users), len(environments.environments), len(passwords.identities), len(relationships.relationships))
	}
	createdEnvironment := environments.environments[0]
	if createdEnvironment.CreatedAt.IsZero() || !createdEnvironment.UpdatedAt.Equal(createdEnvironment.CreatedAt) {
		t.Fatalf("environment timestamps = %s / %s, want matching creation dates", createdEnvironment.CreatedAt, createdEnvironment.UpdatedAt)
	}
	if users.users[0].NormalizedEmail != "admin@example.test" || !users.users[0].MustChangePassword {
		t.Fatalf("user = %+v, want normalized email and password change requirement", users.users[0])
	}
	if string(state.values[bootstrapCompletedStateKey]) != "true" {
		t.Fatal("bootstrap did not persist completion state")
	}
	if string(state.values[bootstrapEnvironmentStateKey]) != environments.environments[0].ID.String() {
		t.Fatalf("environment marker = %q, want environment id", state.values[bootstrapEnvironmentStateKey])
	}
	if err := bootstrap.Start(context.Background()); err != nil {
		t.Fatalf("second Start() error = %v", err)
	}
	restarted := restartBootstrapper(t, bootstrap, bootstrap.config, []byte("a changed bootstrap password"), nil)
	if err := restarted.Start(context.Background()); err != nil {
		t.Fatalf("restart Start() error = %v", err)
	}
	withoutBootstrapConfig := restartBootstrapper(t, bootstrap, config.BootstrapConfig{}, nil, nil)
	if err := withoutBootstrapConfig.Start(context.Background()); err != nil {
		t.Fatalf("restart without bootstrap config error = %v", err)
	}
	if len(users.users) != 1 || len(environments.environments) != 1 || len(passwords.identities) != 1 {
		t.Fatal("restart re-applied bootstrap state")
	}
}

func TestUserOnlyBootstrapRequiresLocalSignIn(t *testing.T) {
	users := &bootstrapUsers{}
	environments := &bootstrapEnvironments{}
	passwords := &bootstrapPasswords{}
	relationships := &bootstrapRelationships{}
	state := &bootstrapState{values: make(map[string][]byte)}
	bootstrap := newBootstrapper(t, users, environments, passwords, relationships, state)
	bootstrap.providers = []Provider{{ID: "corporate", Kind: "oidc"}}
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapRequired) {
		t.Fatalf("bootstrap with no usable administrator = %v, want ErrBootstrapRequired", err)
	}
	if len(state.values) != 0 || len(users.users) != 0 || len(environments.environments) != 0 || len(passwords.identities) != 0 || len(relationships.relationships) != 0 {
		t.Fatal("rejected bootstrap changed installation state")
	}
}

func TestBootstrapperValidatesIdentityMetadataBeforeProvisioning(t *testing.T) {
	for _, test := range []struct {
		name        string
		displayName string
		accountName string
		valid       bool
	}{
		{"display name boundary", strings.Repeat("界", 200), "automation", true},
		{"display name too long", strings.Repeat("a", 201), "automation", false},
		{"display name whitespace", " Operator ", "automation", false},
		{"account name boundary", "Operator", strings.Repeat("界", 128), true},
		{"account name too long", "Operator", strings.Repeat("a", 129), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			bootstrap, machines := newMachineBootstrapper(t, true)
			store := bootstrap.store.(bootstrapTestStore)
			authority := bootstrap.authority.(bootstrapTestAuthority)
			bootstrap.config.AdminDisplayName = test.displayName
			bootstrap.config.ServiceAccountName = test.accountName
			err := bootstrap.Start(t.Context())
			if test.valid {
				if err != nil {
					t.Fatal(err)
				}
				if store.users[0].DisplayName != test.displayName {
					t.Fatal("bootstrap changed the administrator display name")
				}
				for _, account := range machines.accounts {
					if account.Name != test.accountName {
						t.Fatal("bootstrap changed the service-account name")
					}
				}
				return
			}
			if !errors.Is(err, ErrBootstrapFailed) {
				t.Fatalf("invalid metadata: Start() = %v, want bootstrap failure", err)
			}
			if len(store.values) != 0 || len(store.users) != 0 || len(store.environments) != 0 || len(authority.identities) != 0 || len(machines.accounts) != 0 || len(machines.tokens) != 0 || len(bootstrap.relationships.(*bootstrapRelationships).relationships) != 0 {
				t.Fatal("invalid metadata left partially provisioned bootstrap state")
			}
			bootstrap.config.AdminDisplayName = "Operator"
			bootstrap.config.ServiceAccountName = "automation"
			if err := bootstrap.Start(t.Context()); err != nil {
				t.Fatalf("retry with corrected metadata: %v", err)
			}
		})
	}
}

func TestCompletedBootstrapDoesNotRevalidateInitialMetadata(t *testing.T) {
	bootstrap, machines := newMachineBootstrapper(t, true)
	if err := bootstrap.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	configuration := bootstrap.config
	configuration.AdminDisplayName = strings.Repeat("a", 201)
	configuration.ServiceAccountName = strings.Repeat("a", 129)
	restarted := restartBootstrapper(t, bootstrap, configuration, nil, nil)
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("completed bootstrap with unused initial metadata: %v", err)
	}
	if machines.provisions != 1 || len(bootstrap.authority.(bootstrapTestAuthority).identities) != 1 {
		t.Fatal("restart reprovisioned completed identities")
	}
}

func TestBootstrapperBoundsAdvisoryLockStartup(t *testing.T) {
	machines := &bootstrapMachines{}
	bootstrap, err := NewBootstrapper(
		bootstrapTestStore{&bootstrapUsers{}, &bootstrapEnvironments{}, machines, &bootstrapState{}, blockingBootstrapLocker{}},
		bootstrapTestAuthority{&bootstrapPasswords{}, machines},
		&bootstrapRelationships{},
		config.BootstrapConfig{AdminEmail: "admin@example.test", EnvironmentName: "Default"},
		[]byte("password"), nil,
		10*time.Millisecond,
		[]Provider{{ID: "local", Kind: "local"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	err = bootstrap.Start(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrBootstrapFailed) {
		t.Fatalf("Start() error = %v, want bootstrap failure with context deadline", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Start() blocked for %s, want bounded startup", elapsed)
	}
}

func TestBootstrapperDoesNotMarkLateStartupReady(t *testing.T) {
	machines := &bootstrapMachines{}
	bootstrap, err := NewBootstrapper(
		bootstrapTestStore{&bootstrapUsers{}, &bootstrapEnvironments{}, machines, &bootstrapState{}, lateBootstrapLocker{}},
		bootstrapTestAuthority{&bootstrapPasswords{}, machines},
		&bootstrapRelationships{},
		config.BootstrapConfig{}, nil, nil,
		5*time.Millisecond,
		[]Provider{{ID: "local", Kind: "local"}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapFailed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Start() error = %v, want bootstrap failure with deadline", err)
	}
}

func TestBootstrapperRetriesAfterPartialIdentityFailure(t *testing.T) {
	users := &bootstrapUsers{}
	environments := &bootstrapEnvironments{}
	passwords := &bootstrapPasswords{fail: true}
	relationships := &bootstrapRelationships{}
	state := &bootstrapState{values: make(map[string][]byte)}
	bootstrap := newBootstrapper(t, users, environments, passwords, relationships, state)
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapFailed) {
		t.Fatalf("first Start() error = %v, want ErrBootstrapFailed", err)
	}
	if len(users.users) != 1 || users.users[0].Status != "disabled" || len(state.values[bootstrapCompletedStateKey]) != 0 {
		t.Fatal("partial failure did not leave retryable state")
	}
	if err := bootstrap.Start(context.Background()); err != nil {
		t.Fatalf("retry Start() error = %v", err)
	}
	if len(users.users) != 1 || users.users[0].Status != "active" || len(environments.environments) != 1 || len(passwords.identities) != 1 || len(state.values[bootstrapCompletedStateKey]) == 0 {
		t.Fatal("retry did not complete existing partial state")
	}
}

func TestBootstrapperRejectsUnconfiguredInitialState(t *testing.T) {
	for _, scenario := range []struct {
		name            string
		existingUser    bool
		existingAccount bool
		want            error
	}{
		{name: "empty", want: ErrBootstrapRequired},
		{name: "existing user", existingUser: true, want: ErrBootstrapConflict},
		{name: "existing service account", existingAccount: true, want: ErrBootstrapConflict},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			users := &bootstrapUsers{}
			if scenario.existingUser {
				users.users = []db.UserRecord{{ID: uuid.New(), Email: "existing@example.test", NormalizedEmail: "existing@example.test", Status: "active"}}
			}
			machines := &bootstrapMachines{accounts: make(map[uuid.UUID]db.ServiceAccountRecord)}
			if scenario.existingAccount {
				id := uuid.New()
				machines.accounts[id] = db.ServiceAccountRecord{ID: id, Name: "existing", Status: "active"}
			}
			state := &bootstrapState{values: make(map[string][]byte)}
			store := bootstrapTestStore{users, &bootstrapEnvironments{}, machines, state, bootstrapLocker{}}
			bootstrap, err := NewBootstrapper(store, bootstrapTestAuthority{&bootstrapPasswords{}, machines}, &bootstrapRelationships{}, config.BootstrapConfig{}, nil, nil, time.Minute, []Provider{{ID: "local", Kind: "local"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := bootstrap.Start(t.Context()); !errors.Is(err, scenario.want) {
				t.Fatalf("Start() error = %v, want %v", err, scenario.want)
			}
			if len(state.values) != 0 || machines.provisions != 0 {
				t.Fatal("unconfigured bootstrap completed or provisioned an unmarked directory")
			}
		})
	}
}

func TestBootstrapperDoesNotCompletePartialBootstrapWithoutConfiguration(t *testing.T) {
	userID := uuid.New()
	users := &bootstrapUsers{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: userID, Email: "admin@example.test", NormalizedEmail: "admin@example.test", Status: "active"}}}
	state := &bootstrapState{values: map[string][]byte{bootstrapUserStateKey: []byte(userID.String())}}
	machines := &bootstrapMachines{}
	store := bootstrapTestStore{users, &bootstrapEnvironments{}, machines, state, bootstrapLocker{}}
	bootstrap, err := NewBootstrapper(store, bootstrapTestAuthority{&bootstrapPasswords{}, machines}, &bootstrapRelationships{}, config.BootstrapConfig{}, nil, nil, time.Minute, []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("Start() error = %v, want ErrBootstrapConflict", err)
	}
	if _, ok := state.values[bootstrapCompletedStateKey]; ok {
		t.Fatal("partial bootstrap was marked complete without configuration")
	}
}

func TestBootstrapperRejectsExistingUserWithoutPartialBootstrapMarker(t *testing.T) {
	existing := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local",
		ID:              uuid.New(),
		Email:           "admin@example.test",
		NormalizedEmail: "admin@example.test",
		DisplayName:     "Existing user",
		Status:          "active",
	}
	users := &bootstrapUsers{users: []db.UserRecord{existing}}
	environments := &bootstrapEnvironments{}
	passwords := &bootstrapPasswords{}
	relationships := &bootstrapRelationships{}
	state := &bootstrapState{values: make(map[string][]byte)}
	bootstrap := newBootstrapper(t, users, environments, passwords, relationships, state)

	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("Start() error = %v, want ErrBootstrapConflict", err)
	}
	if users.users[0].MustChangePassword || len(passwords.identities) != 0 || len(relationships.relationships) != 0 {
		t.Fatal("existing user was modified or elevated by bootstrap")
	}
	if _, ok := state.values[bootstrapCompletedStateKey]; ok {
		t.Fatal("bootstrap was marked complete after a conflict")
	}
}

func TestBootstrapperRejectsInconsistentPartialUserBeforeMutation(t *testing.T) {
	markerID := uuid.New()
	users := &bootstrapUsers{users: []db.UserRecord{
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: markerID, Email: "admin@example.test", NormalizedEmail: "admin@example.test", DisplayName: "Administrator", Status: "active", MustChangePassword: true},
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "other@example.test", NormalizedEmail: "other@example.test", DisplayName: "Other", Status: "active"},
	}}
	state := &bootstrapState{values: map[string][]byte{bootstrapUserStateKey: []byte(markerID.String())}}
	passwords := &bootstrapPasswords{}
	bootstrap := newBootstrapper(t, users, &bootstrapEnvironments{}, passwords, &bootstrapRelationships{}, state)
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("Start() with an extra user = %v, want ErrBootstrapConflict", err)
	}
	users.users = users.users[:1]
	users.users[0].MustChangePassword = false
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("Start() without a required password change = %v, want ErrBootstrapConflict", err)
	}
	if len(passwords.identities) != 0 {
		t.Fatal("bootstrap provisioned credentials for an inconsistent partial user")
	}
}

func TestCompletedBootstrapRejectsInvalidHistoryIdentifiers(t *testing.T) {
	for _, test := range []struct{ name, key, value string }{
		{"zero user ID", bootstrapUserStateKey, uuid.Nil.String()},
		{"zero environment ID", bootstrapEnvironmentStateKey, uuid.Nil.String()},
		{"malformed environment ID", bootstrapEnvironmentStateKey, "default"},
	} {
		t.Run(test.name, func(t *testing.T) {
			userID := uuid.New()
			users := &bootstrapUsers{users: []db.UserRecord{{ID: userID, Status: "disabled"}}}
			state := &bootstrapState{values: map[string][]byte{
				bootstrapCompletedStateKey:   []byte("true"),
				bootstrapUserStateKey:        []byte(userID.String()),
				bootstrapEnvironmentStateKey: []byte(uuid.NewString()),
			}}
			state.values[test.key] = []byte(test.value)
			bootstrap := newBootstrapper(t, users, &bootstrapEnvironments{}, &bootstrapPasswords{}, &bootstrapRelationships{}, state)
			if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapCompletion) {
				t.Fatalf("Start() = %v, want invalid completion history", err)
			}
		})
	}
}

func TestCompletedBootstrapPreservesHistoryStorageFailure(t *testing.T) {
	for _, key := range []string{bootstrapUserStateKey, bootstrapEnvironmentStateKey} {
		t.Run(key, func(t *testing.T) {
			userID := uuid.New()
			users := &bootstrapUsers{users: []db.UserRecord{{ID: userID, Status: "disabled"}}}
			state := &bootstrapState{
				values: map[string][]byte{
					bootstrapCompletedStateKey:   []byte("true"),
					bootstrapUserStateKey:        []byte(userID.String()),
					bootstrapEnvironmentStateKey: []byte(uuid.NewString()),
				},
				loadErrors: map[string]error{key: db.ErrQuery},
			}
			bootstrap := newBootstrapper(t, users, &bootstrapEnvironments{}, &bootstrapPasswords{}, &bootstrapRelationships{}, state)
			if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapFailed) || !errors.Is(err, db.ErrQuery) || errors.Is(err, ErrBootstrapCompletion) {
				t.Fatalf("Start() = %v, want bootstrap storage failure", err)
			}
		})
	}
}

func TestBootstrapperRejectsCompletedActiveUserWithoutDexIdentity(t *testing.T) {
	userID := uuid.New()
	environmentID := uuid.New()
	users := &bootstrapUsers{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local",
		ID:              userID,
		Email:           "admin@example.test",
		NormalizedEmail: "admin@example.test",
		DisplayName:     "Administrator",
		Status:          "active",
	}}}
	state := &bootstrapState{values: map[string][]byte{
		bootstrapCompletedStateKey:   []byte("true"),
		bootstrapUserStateKey:        []byte(userID.String()),
		bootstrapEnvironmentStateKey: []byte(environmentID.String()),
	}}
	relationships := &bootstrapRelationships{relationships: []authz.Relationship{
		{Principal: authz.User(userID), Relation: authz.RelationAdmin, Resource: authz.System()},
		{Principal: authz.User(userID), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID)},
	}}
	bootstrap := newBootstrapper(t, users, &bootstrapEnvironments{environments: []db.EnvironmentRecord{{ID: environmentID, Name: "Default"}}}, &bootstrapPasswords{}, relationships, state)
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapCompletion) {
		t.Fatalf("Start() error = %v, want ErrBootstrapCompletion", err)
	}
}

func TestBootstrapperAllowsCompletedDisabledMarker(t *testing.T) {
	userID := uuid.New()
	environmentID := uuid.New()
	users := &bootstrapUsers{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local",
		ID:              userID,
		Email:           "admin@example.test",
		NormalizedEmail: "admin@example.test",
		Status:          "disabled",
	}}}
	state := &bootstrapState{values: map[string][]byte{
		bootstrapCompletedStateKey:   []byte("true"),
		bootstrapUserStateKey:        []byte(userID.String()),
		bootstrapEnvironmentStateKey: []byte(environmentID.String()),
	}}
	environments := &bootstrapEnvironments{environments: []db.EnvironmentRecord{{ID: environmentID, Name: "Default"}}}
	relationships := &bootstrapRelationships{relationships: []authz.Relationship{
		{Principal: authz.User(userID), Relation: authz.RelationAdmin, Resource: authz.System()},
		{Principal: authz.User(userID), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID)},
	}}
	bootstrap := newBootstrapper(t, users, environments, &bootstrapPasswords{}, relationships, state)
	if err := bootstrap.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v, want completed disabled marker to remain valid", err)
	}
}

func TestCompletedBootstrapAllowsEnvironmentDeletionAndAdministratorTransfer(t *testing.T) {
	users := &bootstrapUsers{}
	environments := &bootstrapEnvironments{}
	passwords := &bootstrapPasswords{}
	relationships := &bootstrapRelationships{}
	state := &bootstrapState{values: make(map[string][]byte)}
	initial := newBootstrapper(t, users, environments, passwords, relationships, state)
	if err := initial.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Both are supported post-bootstrap lifecycle actions. Completion must not
	// recreate the deleted environment or restore the original administrator.
	environments.environments = nil
	replacementID := uuid.New()
	relationships.relationships = []authz.Relationship{{Principal: authz.User(replacementID), Relation: authz.RelationAdmin, Resource: authz.System()}}
	restarted := restartBootstrapper(t, initial, config.BootstrapConfig{}, nil, nil)
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("restart after lifecycle actions: %v", err)
	}
	if len(environments.environments) != 0 || len(relationships.relationships) != 1 || relationships.relationships[0].Principal.ID != replacementID {
		t.Fatal("restart re-applied bootstrap authorization")
	}
	delete(state.values, bootstrapEnvironmentStateKey)
	if err := restarted.Start(t.Context()); !errors.Is(err, ErrBootstrapCompletion) {
		t.Fatalf("restart without environment history: %v, want ErrBootstrapCompletion", err)
	}
}

func TestCompletedBootstrapPreservesAdministratorProfileChanges(t *testing.T) {
	users := &bootstrapUsers{}
	environments := &bootstrapEnvironments{}
	passwords := &bootstrapPasswords{}
	relationships := &bootstrapRelationships{}
	state := &bootstrapState{values: make(map[string][]byte)}
	initial := newBootstrapper(t, users, environments, passwords, relationships, state)
	if err := initial.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	id := users.users[0].ID
	users.users[0].DisplayName = "Renamed administrator"
	users.users[0].MustChangePassword = false
	restarted := restartBootstrapper(t, initial, initial.config, nil, nil)
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("restart with original bootstrap configuration after profile update: %v", err)
	}
	if len(users.users) != 1 || users.users[0].ID != id || users.users[0].Email != initial.config.AdminEmail || users.users[0].DisplayName != "Renamed administrator" || users.users[0].MustChangePassword {
		t.Fatal("restart restored the original bootstrap profile")
	}
	if len(passwords.identities) != 1 || passwords.identities[0].Email != initial.config.AdminEmail || len(relationships.relationships) != 2 {
		t.Fatal("restart reprovisioned bootstrap credentials or authorization")
	}
}

func TestCompletedBootstrapAllowsAdministratorDeletion(t *testing.T) {
	for _, retainConfiguration := range []bool{false, true} {
		name := "without bootstrap configuration"
		if retainConfiguration {
			name = "with bootstrap configuration"
		}
		t.Run(name, func(t *testing.T) {
			users := &bootstrapUsers{}
			environments := &bootstrapEnvironments{}
			passwords := &bootstrapPasswords{}
			relationships := &bootstrapRelationships{}
			state := &bootstrapState{values: make(map[string][]byte)}
			initial := newBootstrapper(t, users, environments, passwords, relationships, state)
			if err := initial.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			originalMarker := string(state.values[bootstrapUserStateKey])
			replacement := db.UserRecord{IdentityProvider: "local", IdentityProviderKind: "local",
				ID: uuid.New(), Email: "replacement@example.test", NormalizedEmail: "replacement@example.test",
				DisplayName: "Replacement administrator", Status: "active",
			}
			users.users = []db.UserRecord{replacement}
			passwords.identities = []LocalIdentity{{UserID: replacement.ID, Email: replacement.Email}}
			relationships.relationships = []authz.Relationship{
				{Principal: authz.User(replacement.ID), Relation: authz.RelationAdmin, Resource: authz.System()},
				{Principal: authz.User(replacement.ID), Relation: authz.RelationOwner, Resource: authz.Environment(environments.environments[0].ID)},
			}
			bootstrapConfig := config.BootstrapConfig{}
			if retainConfiguration {
				bootstrapConfig = initial.config
			}
			restarted := restartBootstrapper(t, initial, bootstrapConfig, nil, nil)
			if err := restarted.Start(t.Context()); err != nil {
				t.Fatalf("restart after deleting original administrator: %v", err)
			}
			if len(users.users) != 1 || users.users[0].ID != replacement.ID {
				t.Fatal("restart did not preserve the replacement administrator")
			}
			if len(passwords.identities) != 1 || passwords.identities[0].UserID != replacement.ID {
				t.Fatal("restart recreated the deleted administrator's credential")
			}
			if len(relationships.relationships) != 2 {
				t.Fatal("restart re-applied bootstrap authorization")
			}
			for _, relationship := range relationships.relationships {
				if relationship.Principal.ID != replacement.ID {
					t.Fatal("restart restored access to the deleted administrator")
				}
			}
			if string(state.values[bootstrapUserStateKey]) != originalMarker || string(state.values[bootstrapCompletedStateKey]) != "true" {
				t.Fatal("restart rewrote completed bootstrap history")
			}
			state.values[bootstrapEnvironmentStateKey] = []byte("invalid")
			invalid := restartBootstrapper(t, initial, bootstrapConfig, nil, nil)
			if err := invalid.Start(t.Context()); !errors.Is(err, ErrBootstrapCompletion) {
				t.Fatalf("restart with malformed environment history: %v, want ErrBootstrapCompletion", err)
			}
		})
	}
}

func TestBootstrapperOnlyResumesIntoTheMarkedEnvironment(t *testing.T) {
	existingID := uuid.New()
	for _, scenario := range []struct {
		name   string
		marker uuid.UUID
		want   error
	}{
		{"missing marker", uuid.Nil, ErrBootstrapConflict},
		{"other environment", uuid.New(), ErrBootstrapConflict},
		{"matching marker", existingID, nil},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			users := &bootstrapUsers{}
			environments := &bootstrapEnvironments{environments: []db.EnvironmentRecord{{ID: existingID, Name: "Existing"}}}
			state := &bootstrapState{values: make(map[string][]byte)}
			if scenario.marker != uuid.Nil {
				state.values[bootstrapEnvironmentStateKey] = []byte(scenario.marker.String())
			}
			bootstrap := newBootstrapper(t, users, environments, &bootstrapPasswords{}, &bootstrapRelationships{}, state)
			if err := bootstrap.Start(t.Context()); !errors.Is(err, scenario.want) {
				t.Fatalf("Start() error = %v, want %v", err, scenario.want)
			}
			if len(environments.environments) != 1 || environments.environments[0].ID != existingID {
				t.Fatal("bootstrap replaced or duplicated the existing environment")
			}
			if scenario.want != nil && (len(users.users) != 0 || state.values[bootstrapCompletedStateKey] != nil) {
				t.Fatal("bootstrap provisioned an identity for an unmarked environment")
			}
		})
	}
}

func TestBootstrapFailurePreservesOnlySafeClassification(t *testing.T) {
	secret := "dependency-detail-canary"
	err := bootstrapFailure(context.Background(), "count users", errors.Join(db.ErrQuery, errors.New(secret)))
	if !errors.Is(err, ErrBootstrapFailed) {
		t.Fatalf("error = %v, want ErrBootstrapFailed", err)
	}
	if !errors.Is(err, db.ErrQuery) {
		t.Fatalf("error = %v, want database query classification", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error exposed dependency detail: %v", err)
	}
}

func TestBootstrapFailurePreservesCauseDeadline(t *testing.T) {
	err := bootstrapFailure(context.Background(), "create administrator", context.DeadlineExceeded)
	if !errors.Is(err, ErrBootstrapFailed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want bootstrap and deadline classifications", err)
	}
}
