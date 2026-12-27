package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

type bootstrapMachines struct {
	accounts   map[uuid.UUID]db.ServiceAccountRecord
	tokens     map[uuid.UUID]db.APITokenRecord
	exists     bool
	fail       bool
	provisions int
}

func (s *bootstrapMachines) CreateGlobalServiceAccount(_ context.Context, account db.ServiceAccountRecord) (db.ServiceAccountRecord, error) {
	s.accounts[account.ID] = account
	return account, nil
}

func (s *bootstrapMachines) GlobalServiceAccountByID(_ context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	account, ok := s.accounts[id]
	if !ok {
		return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
	}
	return account, nil
}

func (s *bootstrapMachines) CreateAPIToken(_ context.Context, token db.APITokenRecord) error {
	if !s.exists {
		return errors.New("credential metadata unavailable")
	}
	s.tokens[token.ID] = token
	return nil
}

func (s *bootstrapMachines) APITokenByID(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	token, ok := s.tokens[id]
	if !ok {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return token, nil
}

func (s *bootstrapMachines) EnsureMachineCredential(context.Context, uuid.UUID, []byte) error {
	if s.fail {
		return errors.New("credential authority unavailable")
	}
	s.exists = true
	s.provisions++
	return nil
}

func (s *bootstrapMachines) MachineCredentialExists(context.Context, uuid.UUID) (bool, error) {
	return s.exists, nil
}

type bootstrapTestStore struct {
	testPasswordLocker
	userRepositoryFake
	*bootstrapMachines
	state        map[string][]byte
	loadErr      error
	environments []db.EnvironmentRecord
}

func (s *bootstrapTestStore) InTransaction(ctx context.Context, run func(context.Context) error) error {
	return run(ctx)
}

func (s *bootstrapTestStore) LoadStates(context.Context, ...string) (map[string][]byte, error) {
	return s.state, s.loadErr
}

func (s *bootstrapTestStore) SaveState(_ context.Context, key string, value []byte) error {
	s.state[key] = value
	return nil
}

func (s *bootstrapTestStore) HasBootstrapData(context.Context) (bool, error) {
	return len(s.users)+len(s.accounts)+len(s.environments) > 0, nil
}

func (s *bootstrapTestStore) CreateEnvironment(_ context.Context, environment db.EnvironmentRecord) (db.EnvironmentRecord, error) {
	s.environments = append(s.environments, environment)
	return environment, nil
}

type bootstrapTestAuthority struct {
	userPasswordFake
	*bootstrapMachines
}

func (a *bootstrapTestAuthority) Exists(_ context.Context, identity LocalIdentity) (bool, error) {
	return slices.Contains(a.created, identity), nil
}

type bootstrapRelationships struct {
	granted       []authz.Principal
	environmentID uuid.UUID
}

func (r *bootstrapRelationships) GrantInitialAccess(_ context.Context, environmentID uuid.UUID, principals []authz.Principal) error {
	r.environmentID = environmentID
	r.granted = append(r.granted, principals...)
	return nil
}

func newMachineBootstrapper(t *testing.T, withUser bool) (*Bootstrapper, *bootstrapTestStore) {
	t.Helper()
	machines := &bootstrapMachines{accounts: make(map[uuid.UUID]db.ServiceAccountRecord), tokens: make(map[uuid.UUID]db.APITokenRecord)}
	store := &bootstrapTestStore{bootstrapMachines: machines, state: make(map[string][]byte)}
	cfg := config.BootstrapConfig{ServiceAccountName: "automation", EnvironmentName: "Default"}
	var password []byte
	if withUser {
		cfg.AdminEmail = "admin@example.test"
		cfg.AdminDisplayName = "Administrator"
		password = []byte(rand.Text())
	}
	bootstrap, err := NewBootstrapper(store, &bootstrapTestAuthority{bootstrapMachines: machines}, &bootstrapRelationships{}, cfg,
		password, []byte(rand.Text()+rand.Text()), time.Minute, []string{"local"})
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap, store
}

func TestBootstrapperCreatesServiceAccountAndOptionalUser(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		withUser bool
	}{{"service account", false}, {"user and service account", true}} {
		t.Run(scenario.name, func(t *testing.T) {
			withUser := scenario.withUser
			bootstrap, store := newMachineBootstrapper(t, withUser)
			if !withUser {
				bootstrap.providers = []string{"oidc"}
			}
			if err := bootstrap.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(store.accounts) != 1 || len(store.tokens) != 1 || !store.exists {
				t.Fatal("bootstrap did not create the machine identity and credential")
			}
			if len(bootstrap.machineSecret) != 0 || len(bootstrap.password) != 0 {
				t.Fatal("bootstrap retained its client secret")
			}
			token := store.tokens[bootstrapMachineTokenID()]
			relationships := bootstrap.relationships.(*bootstrapRelationships)
			if len(store.environments) != 1 {
				t.Fatal("missing initial environment")
			}
			environment := store.environments[0]
			if environment.Name != "Default" || environment.CreatedAt.IsZero() || !environment.CreatedAt.Equal(environment.UpdatedAt) ||
				relationships.environmentID != environment.ID || string(store.state[bootstrapEnvironmentStateKey]) != environment.ID.String() {
				t.Fatal("initial access did not target the reserved environment")
			}
			grants := relationships.granted
			account := store.accounts[token.ServiceAccountID]
			if account.Name != "automation" || account.CreatedAt.IsZero() || token.Status != db.APITokenActive || !slices.Contains(grants, authz.ServiceAccount(token.ServiceAccountID)) {
				t.Fatal("bootstrap credential missing its administrator account")
			}
			if (len(store.users) != 0) != withUser || withUser && (!store.users[0].MustChangePassword || !slices.Contains(grants, authz.User(store.users[0].ID))) {
				t.Fatal("incorrect initial user, password gate or administrator grant")
			}
			restarted, err := NewBootstrapper(store, bootstrap.authority, relationships, bootstrap.config, nil,
				[]byte(rand.Text()+rand.Text()), time.Minute, bootstrap.providers)
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if store.provisions != 1 || len(relationships.granted) != len(grants) {
				t.Fatal("restart re-provisioned the bootstrap credential")
			}
		})
	}
}

func TestBootstrapperResumesServiceAccountWithoutClaimingExistingAccounts(t *testing.T) {
	bootstrap, store := newMachineBootstrapper(t, false)
	store.fail = true
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapFailed) || strings.Contains(err.Error(), "credential authority unavailable") {
		t.Fatal("credential failure lost its classification or leaked the dependency message", err)
	}
	if len(store.tokens) != 0 {
		t.Fatal("failed native provisioning recorded a credential")
	}
	id := string(store.state[bootstrapServiceAccountStateKey])
	store.fail = false
	bootstrap.config.ServiceAccountName = ""
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapRequired) || store.exists {
		t.Fatal("removing configuration completed an interrupted bootstrap", err)
	}
	bootstrap.config.ServiceAccountName = "another"
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapRequired) || store.exists {
		t.Fatal("partial bootstrap accepted a different owner", err)
	}
	bootstrap.config.ServiceAccountName = "automation"
	if err := bootstrap.Start(t.Context()); err != nil || store.tokens[bootstrapMachineTokenID()].ServiceAccountID.String() != id {
		t.Fatal("retry did not reuse the original reservation", err)
	}
	other, existing := newMachineBootstrapper(t, false)
	existing.accounts[uuid.New()] = db.ServiceAccountRecord{Name: "existing", Status: "active"}
	if err := other.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatal("bootstrap claimed an existing directory")
	}
}

func TestCompletedBootstrapPreservesLifecycleChanges(t *testing.T) {
	t.Run("local administrator after transfer", func(t *testing.T) {
		bootstrap, store := newMachineBootstrapper(t, true)
		if err := bootstrap.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		initial := bootstrap.config
		bootstrap.config = config.BootstrapConfig{}
		authority := bootstrap.authority.(*bootstrapTestAuthority)
		authority.created = nil
		if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapCompletion) {
			t.Fatal("active administrator missing from Dex did not fail closed", err)
		}
		store.users[0].Status = "disabled"
		if err := bootstrap.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		original := store.users[0].ID
		replacement := authz.User(uuid.New())
		store.users = []db.UserRecord{{ID: replacement.ID, Status: "active"}}
		relationships := bootstrap.relationships.(*bootstrapRelationships)
		relationships.granted = []authz.Principal{replacement}
		store.environments = nil
		for _, cfg := range []config.BootstrapConfig{{}, initial} {
			bootstrap.config = cfg
			if err := bootstrap.Start(t.Context()); err != nil || len(store.users) != 1 || store.users[0].ID != replacement.ID ||
				len(store.environments) != 0 || len(authority.created) != 0 || !slices.Equal(relationships.granted, []authz.Principal{replacement}) ||
				string(store.state[bootstrapUserStateKey]) != original.String() {
				t.Fatal("restart restored the original administrator", err)
			}
		}
	})

	for _, state := range []string{"deleted", "disabled", "revoked", "missing credential"} {
		t.Run(state, func(t *testing.T) {
			bootstrap, store := newMachineBootstrapper(t, false)
			if err := bootstrap.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "deleted":
				clear(store.accounts)
			case "disabled":
				for id, account := range store.accounts {
					account.Status = "disabled"
					store.accounts[id] = account
				}
			case "revoked":
				token := store.tokens[bootstrapMachineTokenID()]
				now := time.Now()
				token.Status = db.APITokenRevoking
				token.DisabledAt = &now
				store.tokens[token.ID] = token
			}
			store.exists = false
			bootstrap.config = config.BootstrapConfig{}
			err := bootstrap.Start(t.Context())
			if state == "missing credential" {
				if !errors.Is(err, ErrBootstrapCompletion) {
					t.Fatal("active credential missing from Dex did not fail closed")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if store.provisions != 1 {
				t.Fatal("restart restored removed access")
			}
		})
	}
}
