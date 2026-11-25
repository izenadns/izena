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
	failInsert bool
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
	if !s.exists || s.failInsert {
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

func newMachineBootstrapper(t *testing.T, withUser bool) (*Bootstrapper, *bootstrapMachines) {
	t.Helper()
	machines := &bootstrapMachines{accounts: make(map[uuid.UUID]db.ServiceAccountRecord), tokens: make(map[uuid.UUID]db.APITokenRecord)}
	store := bootstrapTestStore{&bootstrapUsers{}, &bootstrapEnvironments{}, machines, &bootstrapState{values: make(map[string][]byte)}, bootstrapLocker{}}
	configuration := config.BootstrapConfig{ServiceAccountName: "automation", EnvironmentName: "Default"}
	var password []byte
	if withUser {
		configuration.AdminEmail = "admin@example.test"
		configuration.AdminDisplayName = "Administrator"
		password = []byte(rand.Text())
	}
	bootstrap, err := NewBootstrapper(store, bootstrapTestAuthority{&bootstrapPasswords{}, machines}, &bootstrapRelationships{}, configuration,
		password, []byte(rand.Text()+rand.Text()), time.Minute, []Provider{{ID: "local", Kind: "local"}})
	if err != nil {
		t.Fatal(err)
	}
	return bootstrap, machines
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
			if len(bootstrap.machineSecret) != 0 {
				t.Fatal("bootstrap retained its client secret")
			}
			directory := bootstrap.store.(bootstrapTestStore)
			if (len(directory.users) != 0) != withUser {
				t.Fatal("bootstrap created an unexpected user")
			}
			for id, account := range store.accounts {
				if account.Name != "automation" || account.CreatedAt.IsZero() {
					t.Fatal("invalid machine identity metadata")
				}
				principal := authz.ServiceAccount(id)
				for _, target := range []struct {
					relation authz.Relation
					resource authz.Resource
				}{
					{authz.RelationAdmin, authz.System()},
					{authz.RelationOwner, authz.Environment(directory.environments[0].ID)},
				} {
					allowed, err := bootstrap.relationships.(*bootstrapRelationships).Check(t.Context(), principal, target.relation, target.resource)
					if err != nil || !allowed {
						t.Fatal("bootstrap service account lacks administrator or owner access")
					}
				}
			}
			restarted := restartBootstrapper(t, bootstrap, bootstrap.config, nil, []byte(rand.Text()+rand.Text()))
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
	if len(store.tokens) != 0 {
		t.Fatal("failed native provisioning recorded a credential")
	}
	store.fail, store.failInsert = false, true
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapFailed) || !store.exists || len(store.tokens) != 0 {
		t.Fatal("metadata failure did not leave the native credential available to retry", err)
	}
	store.failInsert = false
	store.tokens[bootstrapMachineTokenID()] = db.APITokenRecord{ServiceAccountID: uuid.New(), Status: db.APITokenActive}
	if err := bootstrap.Start(t.Context()); !errors.Is(err, ErrBootstrapConflict) || store.provisions != 1 {
		t.Fatal("conflicting metadata did not stop bootstrap before provisioning", err)
	}
	delete(store.tokens, bootstrapMachineTokenID())
	if err := bootstrap.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(store.accounts) != 1 || len(store.tokens) != 1 || store.tokens[bootstrapMachineTokenID()].Status != db.APITokenActive {
		t.Fatal("resume did not record exactly one active service account credential")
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
	restarted := restartBootstrapper(t, partial, config.BootstrapConfig{}, nil, nil)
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
			restarted := restartBootstrapper(t, bootstrap, config.BootstrapConfig{}, nil, nil)
			err := restarted.Start(t.Context())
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
