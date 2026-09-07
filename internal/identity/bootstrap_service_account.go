package identity

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func bootstrapMachineTokenID() uuid.UUID {
	return uuid.MustParse("00000000-0000-4000-8000-000000000001")
}

type BootstrapServiceAccountStore interface {
	CreateGlobalServiceAccount(context.Context, db.ServiceAccountRecord) (db.ServiceAccountRecord, error)
	GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error)
	CountGlobalServiceAccounts(context.Context, string) (int64, error)
	CreateAPIToken(context.Context, db.APITokenRecord) (db.APITokenRecord, error)
	PublishAPIToken(context.Context, uuid.UUID) (db.APITokenRecord, error)
	APITokenByID(context.Context, uuid.UUID) (db.APITokenRecord, error)
}

type BootstrapServiceAccountAuthority interface {
	EnsureMachineCredential(context.Context, uuid.UUID, []byte) error
	MachineCredentialExists(context.Context, uuid.UUID) (bool, error)
}

type BootstrapServiceAccount struct {
	Store     BootstrapServiceAccountStore
	Authority BootstrapServiceAccountAuthority
	Secret    []byte
}

func (b *Bootstrapper) ensureBootstrapServiceAccount(ctx context.Context) (db.ServiceAccountRecord, error) {
	id, err := b.ensureBootstrapID(ctx, bootstrapServiceAccountStateKey)
	if err != nil {
		return db.ServiceAccountRecord{}, err
	}
	account, err := b.machine.Store.GlobalServiceAccountByID(ctx, id)
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		now := time.Now().UTC()
		account, err = b.machine.Store.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: id, Name: b.config.ServiceAccountName, Status: "active", CreatedAt: now, UpdatedAt: now})
	}
	if err != nil {
		return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "create service account", err)
	}
	if account.Status != "active" || account.Name != b.config.ServiceAccountName {
		return db.ServiceAccountRecord{}, ErrBootstrapConflict
	}
	tokenID := bootstrapMachineTokenID()
	token, err := b.machine.Store.APITokenByID(ctx, tokenID)
	if errors.Is(err, db.ErrAPITokenNotFound) {
		token, err = b.machine.Store.CreateAPIToken(ctx, db.APITokenRecord{
			ID: tokenID, ServiceAccountID: id, Name: "Bootstrap", CreatedAt: time.Now().UTC(), Status: db.APITokenProvisioning,
		})
	}
	if err != nil {
		return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "reserve service-account credential", err)
	}
	if token.ServiceAccountID != id || (token.Status != db.APITokenProvisioning && token.Status != db.APITokenActive) {
		return db.ServiceAccountRecord{}, ErrBootstrapConflict
	}
	if err := b.machine.Authority.EnsureMachineCredential(ctx, tokenID, b.machine.Secret); err != nil {
		return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "create service-account credential", err)
	}
	if token.Status == db.APITokenProvisioning {
		if _, err := b.machine.Store.PublishAPIToken(ctx, tokenID); err != nil {
			return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "publish service-account credential", err)
		}
	}
	return account, nil
}

func (b *Bootstrapper) validateCompletedServiceAccount(ctx context.Context) error {
	id, marked, err := b.bootstrapID(ctx, bootstrapServiceAccountStateKey)
	if errors.Is(err, ErrBootstrapConflict) {
		return ErrBootstrapCompletion
	}
	if err != nil {
		return err
	}
	if !marked {
		if b.config.ServiceAccountName != "" {
			return ErrBootstrapCompletion
		}
		return nil
	}
	account, err := b.machine.Store.GlobalServiceAccountByID(ctx, id)
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return nil
	}
	if err != nil {
		return bootstrapFailure(ctx, "validate service account", err)
	}
	if account.Status != "active" {
		return nil
	}
	token, err := b.machine.Store.APITokenByID(ctx, bootstrapMachineTokenID())
	if errors.Is(err, db.ErrAPITokenNotFound) {
		return nil
	}
	if err != nil {
		return bootstrapFailure(ctx, "validate service-account credential", err)
	}
	if token.ServiceAccountID != id {
		return ErrBootstrapCompletion
	}
	if token.Status != db.APITokenActive {
		return nil
	}
	exists, err := b.machine.Authority.MachineCredentialExists(ctx, token.ID)
	if err != nil {
		return bootstrapFailure(ctx, "validate service-account identity", err)
	}
	if !exists {
		return ErrBootstrapCompletion
	}
	return nil
}
