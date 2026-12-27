package identity

import (
	"context"
	"errors"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestBootstrapState(t *testing.T) {
	id := uuid.New()
	markers := map[string][]byte{
		bootstrapUserStateKey: []byte(id.String()), bootstrapEmailStateKey: []byte("owner@example.test"),
		bootstrapEnvironmentStateKey: []byte(uuid.NewString()), bootstrapEnvironmentNameKey: []byte("Default"),
	}
	if state, complete, err := readBootstrapState(markers); err != nil || complete || state.user.ID != id || state.user.NormalizedEmail != "owner@example.test" {
		t.Fatal("missing reserved user on retry", err)
	}
	markers[bootstrapCompletedStateKey] = []byte("true")
	if _, complete, err := readBootstrapState(markers); err != nil || !complete {
		t.Fatal("missing completion", err)
	}
	for _, test := range []struct{ key, value string }{
		{bootstrapUserStateKey, uuid.Nil.String()},
		{bootstrapUserStateKey, "invalid"},
		{bootstrapEmailStateKey, ""},
		{bootstrapEnvironmentStateKey, uuid.Nil.String()},
		{bootstrapEnvironmentNameKey, ""},
		{bootstrapCompletedStateKey, "false"},
	} {
		state := maps.Clone(markers)
		state[test.key] = []byte(test.value)
		if _, _, err := readBootstrapState(state); !errors.Is(err, ErrBootstrapCompletion) {
			t.Errorf("invalid %s: %v", test.key, err)
		}
	}
}

func TestBootstrapServiceAccountState(t *testing.T) {
	id := uuid.New()
	markers := map[string][]byte{bootstrapServiceAccountStateKey: []byte(id.String()), bootstrapServiceAccountNameKey: []byte("automation"),
		bootstrapEnvironmentStateKey: []byte(uuid.NewString()), bootstrapEnvironmentNameKey: []byte("Default")}
	state, complete, err := readBootstrapState(markers)
	if err != nil || complete || state.user.ID != uuid.Nil || state.accountID != id || state.accountName != "automation" {
		t.Fatal("missing reserved service account on retry", err)
	}
	for _, key := range []string{bootstrapServiceAccountStateKey, bootstrapServiceAccountNameKey, bootstrapEnvironmentStateKey, bootstrapEnvironmentNameKey} {
		partial := maps.Clone(markers)
		delete(partial, key)
		if _, _, err := readBootstrapState(partial); !errors.Is(err, ErrBootstrapConflict) {
			t.Errorf("missing reserved %s: %v", key, err)
		}
		partial[bootstrapCompletedStateKey] = []byte("true")
		if _, _, err := readBootstrapState(partial); !errors.Is(err, ErrBootstrapCompletion) {
			t.Errorf("accepted missing %s: %v", key, err)
		}
	}
}

func TestBootstrapRequiresNamedReservations(t *testing.T) {
	state := map[string][]byte{bootstrapUserStateKey: []byte(uuid.NewString()), bootstrapEnvironmentStateKey: []byte(uuid.NewString())}
	if _, _, err := readBootstrapState(state); !errors.Is(err, ErrBootstrapConflict) {
		t.Errorf("incomplete reservation = %v", err)
	}
	state[bootstrapCompletedStateKey] = []byte("true")
	if _, _, err := readBootstrapState(state); !errors.Is(err, ErrBootstrapCompletion) {
		t.Errorf("incomplete completion = %v", err)
	}
}

func TestBootstrapFailureRetainsOnlyKnownCauses(t *testing.T) {
	for _, cause := range []error{ErrIdentityExists, ErrIdentityConflict, ErrPasswordUnavailable} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		err := bootstrapFailure(ctx, "create administrator identity", errors.Join(cause, errors.New("private dependency message")))
		if !errors.Is(err, ErrBootstrapFailed) || !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "private") {
			t.Fatalf("unexpected bootstrap classification for %v", cause)
		}
	}
}

func TestCompletedBootstrapDoesNotRevalidateInitialMetadata(t *testing.T) {
	bootstrap, machines := newMachineBootstrapper(t, true)
	if err := bootstrap.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	machines.users[0].DisplayName = "Renamed"
	machines.users[0].MustChangePassword = false
	configuration := bootstrap.config
	configuration.AdminDisplayName = strings.Repeat("a", 201)
	configuration.ServiceAccountName = strings.Repeat("a", 129)
	restarted, err := NewBootstrapper(bootstrap.store, bootstrap.authority, bootstrap.relationships, configuration, []byte(uuid.NewString()), nil, bootstrap.startupTimeout, bootstrap.providers)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(t.Context()); err != nil {
		t.Fatalf("completed bootstrap with unused initial metadata: %v", err)
	}
	if machines.users[0].DisplayName != "Renamed" || machines.users[0].MustChangePassword || machines.provisions != 1 || len(bootstrap.authority.(*bootstrapTestAuthority).created) != 1 {
		t.Fatal("restart reprovisioned completed identities")
	}
	machines.loadErr = db.ErrQuery
	if err := restarted.Start(t.Context()); !errors.Is(err, db.ErrQuery) || !errors.Is(err, ErrBootstrapFailed) || errors.Is(err, ErrBootstrapCompletion) {
		t.Fatalf("failed to distinguish unavailable state from invalid completion: %v", err)
	}
}

func TestBootstrapperRetriesAfterPartialIdentityFailure(t *testing.T) {
	bootstrap, store := newMachineBootstrapper(t, true)
	authority := bootstrap.authority.(*bootstrapTestAuthority)
	authority.userPasswordFake.fail = ErrPasswordUnavailable
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrPasswordUnavailable) ||
		len(store.users) != 0 || store.provisions != 0 || store.state[bootstrapCompletedStateKey] != nil {
		t.Fatal("failed identity provisioning published application data", err)
	}
	id := uuid.MustParse(string(store.state[bootstrapUserStateKey]))
	authority.userPasswordFake.fail = nil
	store.users = []db.UserRecord{{ID: id, IdentityProvider: "local", NormalizedEmail: bootstrap.config.AdminEmail, MustChangePassword: true, Status: "disabled"}}
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) || store.users[0].Status != "disabled" {
		t.Fatal("retry adopted a published user", err)
	}
	store.users = nil
	environmentID := uuid.MustParse(string(store.state[bootstrapEnvironmentStateKey]))
	store.environments = []db.EnvironmentRecord{{ID: environmentID, Name: "Default"}}
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatal("retry adopted an existing environment", err)
	}
	store.environments = nil
	bootstrap.config.EnvironmentName = "Other"
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapRequired) {
		t.Fatal("retry changed the reserved environment", err)
	}
	bootstrap.config.EnvironmentName = "Default"
	if err := bootstrap.Start(t.Context()); err != nil || len(store.users) != 1 || store.users[0].ID != id || store.users[0].Status != "active" {
		t.Fatal("retry did not publish the reserved administrator", err)
	}
}

func TestBootstrapperRejectsUnconfiguredInitialState(t *testing.T) {
	bootstrap, store := newMachineBootstrapper(t, false)
	bootstrap.config.ServiceAccountName, bootstrap.machineSecret = "", nil
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapRequired) {
		t.Fatal("empty installation started without an administrator", err)
	}
	store.users = []db.UserRecord{{ID: uuid.New()}}
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) || len(store.state) != 0 {
		t.Fatal("unmarked user was accepted as an initial administrator", err)
	}
}

type bootstrapLockWait struct {
	bootstrapStore
	late bool
}

func (l bootstrapLockWait) Lock(ctx context.Context, _ func(context.Context) error) error {
	<-ctx.Done()
	if l.late {
		return nil
	}
	return ctx.Err()
}

func TestBootstrapperBoundsAdvisoryLockStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, late := range []bool{false, true} {
			bootstrap, _ := newMachineBootstrapper(t, true)
			bootstrap.store = bootstrapLockWait{bootstrap.store, late}
			bootstrap.startupTimeout = time.Second
			if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapFailed) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("bootstrap after lock deadline (late success %v): %v", late, err)
			}
		}
	})
}

func TestUserOnlyBootstrapRequiresLocalSignIn(t *testing.T) {
	bootstrap, store := newMachineBootstrapper(t, true)
	bootstrap.config.ServiceAccountName, bootstrap.machineSecret = "", nil
	bootstrap.providers = []string{"oidc"}
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapRequired) || len(store.state) != 0 {
		t.Fatalf("bootstrap without a usable administrator: %v", err)
	}
	bootstrap.providers = []string{"local"}
	if err := bootstrap.Start(t.Context()); err != nil || len(store.users) != 1 || len(store.accounts) != 0 {
		t.Fatal("local administrator setup failed", err)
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
			bootstrap, store := newMachineBootstrapper(t, true)
			authority := bootstrap.authority.(*bootstrapTestAuthority)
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
				for _, account := range store.accounts {
					if account.Name != test.accountName {
						t.Fatal("bootstrap changed the service-account name")
					}
				}
				return
			}
			if !errors.Is(err, ErrBootstrapFailed) {
				t.Fatalf("invalid metadata: Start() = %v, want bootstrap failure", err)
			}
			if len(store.state) != 0 || len(store.users) != 0 || len(authority.created) != 0 || len(store.accounts) != 0 || len(store.tokens) != 0 || len(bootstrap.relationships.(*bootstrapRelationships).granted) != 0 {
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
