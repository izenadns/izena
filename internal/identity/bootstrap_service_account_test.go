package identity

import (
	"context"
	"crypto/rand"
	"errors"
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

func (s *bootstrapMachines) CountGlobalServiceAccounts(context.Context, string) (int64, error) {
	return int64(len(s.accounts)), nil
}

func (s *bootstrapMachines) CreateAPIToken(_ context.Context, token db.APITokenRecord) (db.APITokenRecord, error) {
	s.tokens[token.ID] = token
	return token, nil
}

func (s *bootstrapMachines) PublishAPIToken(_ context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	token := s.tokens[id]
	if token.Status != db.APITokenProvisioning {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	token.Status = db.APITokenActive
	s.tokens[id] = token
	return token, nil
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

func emptyBootstrapServiceAccount() BootstrapServiceAccount {
	store := &bootstrapMachines{}
	return BootstrapServiceAccount{Store: store, Authority: store}
}

func newMachineBootstrapper(t *testing.T, withUser bool) (*Bootstrapper, *bootstrapMachines) {
	t.Helper()
	store := &bootstrapMachines{accounts: make(map[uuid.UUID]db.ServiceAccountRecord), tokens: make(map[uuid.UUID]db.APITokenRecord)}
	configuration := config.BootstrapConfig{ServiceAccountName: "automation", EnvironmentName: "Default"}
	var password []byte
	if withUser {
		configuration.AdminEmail = "admin@example.test"
		configuration.AdminDisplayName = "Administrator"
		password = []byte(rand.Text())
	}
	bootstrap, err := NewBootstrapperWithTimeout(&bootstrapUsers{}, &bootstrapEnvironments{}, &bootstrapPasswords{}, &bootstrapRelationships{}, &bootstrapState{values: make(map[string][]byte)}, bootstrapLocker{}, configuration, password, time.Minute, BootstrapServiceAccount{Store: store, Authority: store, Secret: []byte(rand.Text() + rand.Text())}, []Provider{{ID: "local", Kind: "local"}})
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
				bootstrap.providers = []Provider{{ID: "corporate", Kind: "oidc"}}
			}
			if err := bootstrap.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(store.accounts) != 1 || len(store.tokens) != 1 || !store.exists {
				t.Fatal("bootstrap did not create the machine identity and credential")
			}
			if len(bootstrap.machine.Secret) != 0 {
				t.Fatal("bootstrap retained its client secret")
			}
			count, err := bootstrap.users.CountUsers(t.Context())
			var expectedUsers int64
			if withUser {
				expectedUsers = 1
			}
			if err != nil || count != expectedUsers {
				t.Fatal("bootstrap created an unexpected user")
			}
			for id, account := range store.accounts {
				if account.Name != "automation" || account.CreatedAt.IsZero() {
					t.Fatal("invalid machine identity metadata")
				}
				principal := authz.ServiceAccount(id.String())
				for _, target := range []struct {
					relation authz.Relation
					resource authz.Resource
				}{
					{authz.RelationAdmin, authz.System("global")},
					{authz.RelationOwner, authz.Environment(bootstrap.environments.(*bootstrapEnvironments).environments[0].ID.String())},
				} {
					allowed, err := bootstrap.relationships.(*bootstrapRelationships).Check(t.Context(), principal, target.relation, target.resource)
					if err != nil || !allowed {
						t.Fatal("bootstrap service account lacks administrator or owner access")
					}
				}
			}
			restarted, err := NewBootstrapperWithTimeout(bootstrap.users, bootstrap.environments, bootstrap.passwords, bootstrap.relationships, bootstrap.state, bootstrap.locker, bootstrap.config, nil, time.Minute, BootstrapServiceAccount{Store: store, Authority: store, Secret: []byte(rand.Text() + rand.Text())}, []Provider{{ID: "local", Kind: "local"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := restarted.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if store.provisions != 1 || len(store.tokens) != 1 || len(store.accounts) != 1 {
				t.Fatal("restart re-provisioned the bootstrap credential")
			}
		})
	}
}

func TestBootstrapperResumesServiceAccountWithoutClaimingExistingAccounts(t *testing.T) {
	bootstrap, store := newMachineBootstrapper(t, false)
	store.fail = true
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapFailed) {
		t.Fatal("credential failure did not stop startup")
	}
	if token := store.tokens[bootstrapMachineTokenID()]; token.Status != db.APITokenProvisioning {
		t.Fatalf("failed bootstrap credential = %q, want provisioning", token.Status)
	}
	store.fail = false
	if err := bootstrap.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(store.accounts) != 1 || len(store.tokens) != 1 {
		t.Fatal("resume duplicated the service account")
	}
	other, existing := newMachineBootstrapper(t, false)
	existing.accounts[uuid.New()] = db.ServiceAccountRecord{Name: "existing", Status: "active"}
	if err := other.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatal("bootstrap claimed an existing directory")
	}
	partial, failing := newMachineBootstrapper(t, false)
	failing.fail = true
	if err := partial.Start(t.Context()); err == nil {
		t.Fatal("expected partial bootstrap")
	}
	restarted, err := NewBootstrapperWithTimeout(partial.users, partial.environments, partial.passwords, partial.relationships, partial.state, partial.locker, config.BootstrapConfig{}, nil, time.Minute, BootstrapServiceAccount{Store: failing, Authority: failing}, []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) {
		t.Fatal("removing configuration completed a partial bootstrap")
	}
}

func TestCompletedMachineBootstrapPreservesLifecycleChanges(t *testing.T) {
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
			restarted, err := NewBootstrapperWithTimeout(bootstrap.users, bootstrap.environments, bootstrap.passwords, bootstrap.relationships, bootstrap.state, bootstrap.locker, config.BootstrapConfig{}, nil, time.Minute, BootstrapServiceAccount{Store: store, Authority: store}, []Provider{{ID: "local", Kind: "local"}})
			if err != nil {
				t.Fatal(err)
			}
			err = restarted.Start(t.Context())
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
