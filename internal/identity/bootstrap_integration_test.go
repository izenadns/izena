//go:build integration

package identity

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/jobs"
	"github.com/izenadns/izena/internal/secrets"
)

// Fail the last write, after the application has attempted every insert.
type interruptedPublication struct{ *db.Pool }

func (p interruptedPublication) SaveState(ctx context.Context, key string, value []byte) error {
	if key == bootstrapCompletedStateKey {
		return db.ErrQuery
	}
	return p.Pool.SaveState(ctx, key, value)
}

func TestBootstrapPublicationIsAtomic(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, os.Getenv("IZENA_TEST_BOOTSTRAP_DATABASE_URL"), 4)
	bootstrap, _ := newMachineBootstrapper(t, true)
	bootstrap.store = interruptedPublication{pool}
	if err := bootstrap.Start(ctx); !errors.Is(err, db.ErrQuery) {
		t.Fatalf("completion failure: %v", err)
	}
	state, err := pool.LoadStates(ctx, bootstrapUserStateKey, bootstrapServiceAccountStateKey, bootstrapCompletedStateKey, bootstrapEnvironmentStateKey)
	if err != nil || state[bootstrapCompletedStateKey] != nil {
		t.Fatalf("interrupted bootstrap marked complete: %v", err)
	}
	// A startup that lost its installation marker must not bind the existing
	// reservations to a new key, even though no identities were published.
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.InstallationKey(ctx, pool, key); !errors.Is(err, secrets.ErrInvalidKey) {
		t.Fatal("installation key can be replaced after reservation", err)
	}
	userID := uuid.MustParse(string(state[bootstrapUserStateKey]))
	accountID := uuid.MustParse(string(state[bootstrapServiceAccountStateKey]))
	if _, err := pool.UserByID(ctx, userID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("user published before completion: %v", err)
	}
	if _, err := pool.GlobalServiceAccountByID(ctx, accountID); !errors.Is(err, db.ErrServiceAccountNotFound) {
		t.Fatalf("service account published before completion: %v", err)
	}
	if _, err := pool.APITokenByID(ctx, bootstrapMachineTokenID()); !errors.Is(err, db.ErrAPITokenNotFound) {
		t.Fatalf("token published before completion: %v", err)
	}
	environmentID := uuid.MustParse(string(state[bootstrapEnvironmentStateKey]))
	if _, err := pool.EnvironmentByID(ctx, environmentID); !errors.Is(err, db.ErrEnvironmentNotFound) {
		t.Fatalf("environment published before completion: %v", err)
	}
	bootstrap.store = pool
	if err := bootstrap.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if user, err := pool.UserByID(ctx, userID); err != nil || user.Status != "active" {
		t.Fatal("retry lost the reserved administrator", err)
	}
	if token, err := pool.APITokenByID(ctx, bootstrapMachineTokenID()); err != nil || token.ServiceAccountID != accountID {
		t.Fatal("retry lost the reserved service account", err)
	}
	if _, err := pool.EnvironmentByID(ctx, environmentID); err != nil {
		t.Fatal("retry lost the reserved environment", err)
	}
	if active, err := pool.HasBootstrapData(ctx); err != nil || !active {
		t.Fatal("published identities no longer protect bootstrap state", err)
	}
	done, err := pool.LoadStates(ctx, bootstrapCompletedStateKey)
	if err != nil || string(done[bootstrapCompletedStateKey]) != "true" {
		t.Fatal("retry failed to record completion", err)
	}
}
