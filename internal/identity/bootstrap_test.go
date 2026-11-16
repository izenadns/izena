package identity

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

type bootstrapState struct {
	values     map[string][]byte
	loadErrors map[string]error
}

func (s *bootstrapState) LoadState(_ context.Context, key string) ([]byte, error) {
	if err := s.loadErrors[key]; err != nil {
		return nil, err
	}
	value, ok := s.values[key]
	if !ok {
		return nil, db.ErrSystemStateNotFound
	}
	return append([]byte(nil), value...), nil
}

func (s *bootstrapState) SaveState(_ context.Context, key string, value []byte) error {
	s.values[key] = append([]byte(nil), value...)
	return nil
}

type bootstrapUsers struct {
	users []db.UserRecord
}

func (u *bootstrapUsers) CountUsers(context.Context) (int64, error) { return int64(len(u.users)), nil }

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

func (t *bootstrapEnvironments) CountEnvironments(context.Context) (int64, error) {
	return int64(len(t.environments)), nil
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
	updates    []LocalIdentity
}

func (p *bootstrapPasswords) Exists(_ context.Context, identity LocalIdentity) (bool, error) {
	for _, existing := range p.identities {
		if existing.Email == identity.Email && existing.UserID == identity.UserID {
			return true, nil
		}
	}
	return false, nil
}

func (p *bootstrapPasswords) SetEnabled(ctx context.Context, identity LocalIdentity, _ bool) error {
	exists, err := p.Exists(ctx, identity)
	if err != nil {
		return err
	}
	if !exists {
		return ErrIdentityMissing
	}
	return nil
}

func (p *bootstrapPasswords) Create(_ context.Context, identity LocalIdentity, _ []byte) error {
	if p.fail {
		p.fail = false
		return errors.New("identity dependency failed")
	}
	p.identities = append(p.identities, identity)
	return nil
}

func (p *bootstrapPasswords) ReplacePassword(_ context.Context, identity LocalIdentity, _ []byte) error {
	if p.fail {
		return errors.New("identity dependency failed")
	}
	p.updates = append(p.updates, identity)
	return nil
}

type bootstrapRelationships struct {
	relationships []authz.Relationship
}

func (r *bootstrapRelationships) Ensure(_ context.Context, principal authz.Principal, relation authz.Relation, resource authz.Resource) error {
	r.relationships = append(r.relationships, authz.Relationship{Principal: principal, Relation: relation, Resource: resource})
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

func (bootstrapLocker) WithAdvisoryLock(ctx context.Context, _ int64, fn func(context.Context) error) error {
	return fn(ctx)
}

type blockingBootstrapLocker struct{}

func (blockingBootstrapLocker) WithAdvisoryLock(ctx context.Context, _ int64, _ func(context.Context) error) error {
	<-ctx.Done()
	return ctx.Err()
}

type lateBootstrapLocker struct{}

func (lateBootstrapLocker) WithAdvisoryLock(_ context.Context, _ int64, _ func(context.Context) error) error {
	time.Sleep(20 * time.Millisecond)
	return nil
}

func newBootstrapper(t *testing.T, users *bootstrapUsers, environments *bootstrapEnvironments, passwords *bootstrapPasswords, relationships *bootstrapRelationships, state *bootstrapState) *Bootstrapper {
	t.Helper()
	bootstrap, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, config.BootstrapConfig{
		AdminEmail:       "Admin@Example.Test",
		AdminDisplayName: "Administrator",
		EnvironmentName:  "Default",
	}, []byte("correct horse battery staple"), time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatalf("NewBootstrapperWithTimeout() error = %v", err)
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
	restarted, err := NewBootstrapperWithTimeout(
		users,
		environments,
		passwords,
		relationships,
		state,
		bootstrapLocker{},
		config.BootstrapConfig{
			AdminEmail:       "Admin@Example.Test",
			AdminDisplayName: "Administrator",
			EnvironmentName:  "Default",
		},
		[]byte("a changed bootstrap password"),
		time.Minute, emptyBootstrapServiceAccount(),
		[]Provider{{ID: "local", Kind: "local"}},
	)
	if err != nil {
		t.Fatalf("NewBootstrapperWithTimeout() restart error = %v", err)
	}
	if err := restarted.Start(context.Background()); err != nil {
		t.Fatalf("restart Start() error = %v", err)
	}
	withoutBootstrapConfig, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, config.BootstrapConfig{}, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatalf("NewBootstrapperWithTimeout() without bootstrap config error = %v", err)
	}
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
			bootstrap.config.AdminDisplayName = test.displayName
			bootstrap.config.ServiceAccountName = test.accountName
			err := bootstrap.Start(t.Context())
			if test.valid {
				if err != nil {
					t.Fatal(err)
				}
				if bootstrap.users.(*bootstrapUsers).users[0].DisplayName != test.displayName {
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
			if len(bootstrap.state.(*bootstrapState).values) != 0 || len(bootstrap.users.(*bootstrapUsers).users) != 0 || len(bootstrap.environments.(*bootstrapEnvironments).environments) != 0 || len(bootstrap.passwords.(*bootstrapPasswords).identities) != 0 || len(machines.accounts) != 0 || len(machines.tokens) != 0 || len(bootstrap.relationships.(*bootstrapRelationships).relationships) != 0 {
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
	restarted, err := NewBootstrapperWithTimeout(bootstrap.users, bootstrap.environments, bootstrap.passwords, bootstrap.relationships, bootstrap.state, bootstrap.locker, configuration, nil, time.Minute, BootstrapServiceAccount{Store: machines, Authority: machines}, []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("completed bootstrap with unused initial metadata: %v", err)
	}
	if machines.provisions != 1 || len(bootstrap.passwords.(*bootstrapPasswords).identities) != 1 {
		t.Fatal("restart reprovisioned completed identities")
	}
}

func TestBootstrapperBoundsAdvisoryLockStartup(t *testing.T) {
	users := &bootstrapUsers{}
	state := &bootstrapState{values: make(map[string][]byte)}
	bootstrap, err := NewBootstrapperWithTimeout(
		users,
		&bootstrapEnvironments{},
		&bootstrapPasswords{},
		&bootstrapRelationships{},
		state,
		blockingBootstrapLocker{},
		config.BootstrapConfig{AdminEmail: "admin@example.test", EnvironmentName: "Default"},
		[]byte("password"),
		10*time.Millisecond,
		emptyBootstrapServiceAccount(),
		[]Provider{{ID: "local", Kind: "local"}},
	)
	if err != nil {
		t.Fatalf("NewBootstrapperWithTimeout() error = %v", err)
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
	bootstrap, err := NewBootstrapperWithTimeout(
		&bootstrapUsers{},
		&bootstrapEnvironments{},
		&bootstrapPasswords{},
		&bootstrapRelationships{},
		&bootstrapState{values: make(map[string][]byte)},
		lateBootstrapLocker{},
		config.BootstrapConfig{},
		nil,
		5*time.Millisecond,
		emptyBootstrapServiceAccount(),
		[]Provider{{ID: "local", Kind: "local"}},
	)
	if err != nil {
		t.Fatalf("NewBootstrapperWithTimeout() error = %v", err)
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
			bootstrap, err := NewBootstrapperWithTimeout(users, &bootstrapEnvironments{}, &bootstrapPasswords{}, &bootstrapRelationships{}, state, bootstrapLocker{}, config.BootstrapConfig{}, nil, time.Minute, BootstrapServiceAccount{Store: machines, Authority: machines}, []Provider{{ID: "local", Kind: "local"}})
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
	bootstrap, err := NewBootstrapperWithTimeout(users, &bootstrapEnvironments{}, &bootstrapPasswords{}, &bootstrapRelationships{}, state, bootstrapLocker{}, config.BootstrapConfig{}, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatalf("NewBootstrapperWithTimeout() error = %v", err)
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

func TestBootstrapperRejectsPartialMarkerWithAdditionalUserBeforeMutation(t *testing.T) {
	markerID := uuid.New()
	users := &bootstrapUsers{users: []db.UserRecord{
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: markerID, Email: "admin@example.test", NormalizedEmail: "admin@example.test", DisplayName: "Administrator", Status: "active"},
		{IdentityProvider: "local", IdentityProviderKind: "local", ID: uuid.New(), Email: "other@example.test", NormalizedEmail: "other@example.test", DisplayName: "Other", Status: "active"},
	}}
	state := &bootstrapState{values: map[string][]byte{bootstrapUserStateKey: []byte(markerID.String())}}
	passwords := &bootstrapPasswords{}
	bootstrap := newBootstrapper(t, users, &bootstrapEnvironments{}, passwords, &bootstrapRelationships{}, state)
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("Start() error = %v, want ErrBootstrapConflict", err)
	}
	if len(passwords.identities) != 0 {
		t.Fatal("bootstrap mutated the marked identity before rejecting extra users")
	}
}

func TestBootstrapperRejectsInconsistentCompletionState(t *testing.T) {
	userID := uuid.New()
	users := &bootstrapUsers{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local",
		ID:              userID,
		Email:           "admin@example.test",
		NormalizedEmail: "admin@example.test",
		Status:          "active",
	}}}
	environmentID := uuid.New()
	state := &bootstrapState{values: map[string][]byte{
		bootstrapCompletedStateKey:   []byte("true"),
		bootstrapUserStateKey:        []byte(userID.String()),
		bootstrapEnvironmentStateKey: []byte("default"),
	}}
	bootstrap := newBootstrapper(t, users, &bootstrapEnvironments{environments: []db.EnvironmentRecord{{ID: environmentID, Name: "Default"}}}, &bootstrapPasswords{}, &bootstrapRelationships{}, state)
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapCompletion) {
		t.Fatalf("Start() error = %v, want ErrBootstrapCompletion", err)
	}
}

func TestCompletedBootstrapRejectsZeroHistoryIdentifiers(t *testing.T) {
	for _, key := range []string{bootstrapUserStateKey, bootstrapEnvironmentStateKey} {
		t.Run(key, func(t *testing.T) {
			userID := uuid.New()
			users := &bootstrapUsers{users: []db.UserRecord{{ID: userID, Status: "disabled"}}}
			state := &bootstrapState{values: map[string][]byte{
				bootstrapCompletedStateKey:   []byte("true"),
				bootstrapUserStateKey:        []byte(userID.String()),
				bootstrapEnvironmentStateKey: []byte(uuid.NewString()),
			}}
			state.values[key] = []byte(uuid.Nil.String())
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
		{Principal: authz.User(userID.String()), Relation: authz.RelationAdmin, Resource: authz.System("global")},
		{Principal: authz.User(userID.String()), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID.String())},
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
		{Principal: authz.User(userID.String()), Relation: authz.RelationAdmin, Resource: authz.System("global")},
		{Principal: authz.User(userID.String()), Relation: authz.RelationOwner, Resource: authz.Environment(environmentID.String())},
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
	relationships.relationships = []authz.Relationship{{Principal: authz.User("replacement"), Relation: authz.RelationAdmin, Resource: authz.System("global")}}
	restarted, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, config.BootstrapConfig{}, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("restart after lifecycle actions: %v", err)
	}
	if len(environments.environments) != 0 || len(relationships.relationships) != 1 || relationships.relationships[0].Principal.ID != "replacement" {
		t.Fatal("restart re-applied bootstrap authorization")
	}
	delete(state.values, bootstrapEnvironmentStateKey)
	inconsistent, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, config.BootstrapConfig{}, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := inconsistent.Start(t.Context()); !errors.Is(err, ErrBootstrapCompletion) {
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
	restarted, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, initial.config, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("restart with original bootstrap configuration after profile update: %v", err)
	}
	if len(users.users) != 1 || users.users[0].ID != id || users.users[0].Email != initial.config.AdminEmail || users.users[0].DisplayName != "Renamed administrator" {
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
			passwords.identities = []LocalIdentity{{UserID: replacement.ID.String(), Email: replacement.Email}}
			relationships.relationships = []authz.Relationship{
				{Principal: authz.User(replacement.ID.String()), Relation: authz.RelationAdmin, Resource: authz.System("global")},
				{Principal: authz.User(replacement.ID.String()), Relation: authz.RelationOwner, Resource: authz.Environment(environments.environments[0].ID.String())},
			}
			bootstrapConfig := config.BootstrapConfig{}
			if retainConfiguration {
				bootstrapConfig = initial.config
			}
			restarted, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, bootstrapConfig, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted.Start(t.Context()); err != nil {
				t.Fatalf("restart after deleting original administrator: %v", err)
			}
			if len(users.users) != 1 || users.users[0].ID != replacement.ID {
				t.Fatal("restart did not preserve the replacement administrator")
			}
			if len(passwords.identities) != 1 || passwords.identities[0].UserID != replacement.ID.String() {
				t.Fatal("restart recreated the deleted administrator's credential")
			}
			if len(relationships.relationships) != 2 {
				t.Fatal("restart re-applied bootstrap authorization")
			}
			for _, relationship := range relationships.relationships {
				if relationship.Principal.ID != replacement.ID.String() {
					t.Fatal("restart restored access to the deleted administrator")
				}
			}
			if string(state.values[bootstrapUserStateKey]) != originalMarker || string(state.values[bootstrapCompletedStateKey]) != "true" {
				t.Fatal("restart rewrote completed bootstrap history")
			}
			state.values[bootstrapEnvironmentStateKey] = []byte("invalid")
			invalid, err := NewBootstrapperWithTimeout(users, environments, passwords, relationships, state, bootstrapLocker{}, bootstrapConfig, nil, time.Minute, emptyBootstrapServiceAccount(), []Provider{{ID: "local", Kind: "local"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := invalid.Start(t.Context()); !errors.Is(err, ErrBootstrapCompletion) {
				t.Fatalf("restart with malformed environment history: %v, want ErrBootstrapCompletion", err)
			}
		})
	}
}

func TestBootstrapperRejectsExistingEnvironmentWithoutPartialMarker(t *testing.T) {
	users := &bootstrapUsers{}
	environments := &bootstrapEnvironments{environments: []db.EnvironmentRecord{{ID: uuid.New(), Name: "Existing"}}}
	state := &bootstrapState{values: make(map[string][]byte)}
	bootstrap := newBootstrapper(t, users, environments, &bootstrapPasswords{}, &bootstrapRelationships{}, state)
	if err := bootstrap.Start(context.Background()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatalf("Start() error = %v, want ErrBootstrapConflict", err)
	}
	if len(users.users) != 0 || len(state.values) != 0 {
		t.Fatal("bootstrap mutated identity state while rejecting existing environment")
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

func (*bootstrapPasswords) ValidatePassword(password []byte) error {
	if len(password) < 12 {
		return ErrInvalidPassword
	}
	return nil
}
