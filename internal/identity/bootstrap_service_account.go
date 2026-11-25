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

func (b *Bootstrapper) ensureBootstrapServiceAccount(ctx context.Context, id uuid.UUID) (db.ServiceAccountRecord, error) {
	id, err := b.ensureBootstrapID(ctx, bootstrapServiceAccountStateKey, id)
	if err != nil {
		return db.ServiceAccountRecord{}, err
	}
	account, err := b.store.GlobalServiceAccountByID(ctx, id)
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		now := time.Now().UTC()
		account, err = b.store.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{ID: id, Name: b.config.ServiceAccountName, Status: "active", CreatedAt: now, UpdatedAt: now})
	}
	if err != nil {
		return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "create service account", err)
	}
	if account.Status != "active" || account.Name != b.config.ServiceAccountName {
		return db.ServiceAccountRecord{}, ErrBootstrapConflict
	}
	tokenID := bootstrapMachineTokenID()
	token, err := b.store.APITokenByID(ctx, tokenID)
	missing := errors.Is(err, db.ErrAPITokenNotFound)
	if err != nil && !missing {
		return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "load service-account credential", err)
	}
	if !missing && (token.ServiceAccountID != id || token.Status != db.APITokenActive) {
		return db.ServiceAccountRecord{}, ErrBootstrapConflict
	}
	// The fixed client ID and configured secret let Dex retry before Izena records it.
	if err := b.authority.EnsureMachineCredential(ctx, tokenID, b.machineSecret); err != nil {
		return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "create service-account credential", err)
	}
	if missing {
		if err := b.store.CreateAPIToken(ctx, db.APITokenRecord{ID: tokenID, ServiceAccountID: id, Name: "Bootstrap", CreatedAt: time.Now().UTC(), Status: db.APITokenActive}); err != nil {
			return db.ServiceAccountRecord{}, bootstrapFailure(ctx, "record service-account credential", err)
		}
	}
	return account, nil
}

func (b *Bootstrapper) validateCompletedServiceAccount(ctx context.Context, id uuid.UUID) error {
	if id == uuid.Nil {
		if b.config.ServiceAccountName != "" {
			return ErrBootstrapCompletion
		}
		return nil
	}
	account, err := b.store.GlobalServiceAccountByID(ctx, id)
	if errors.Is(err, db.ErrServiceAccountNotFound) {
		return nil
	}
	if err != nil {
		return bootstrapFailure(ctx, "validate service account", err)
	}
	if account.Status != "active" {
		return nil
	}
	token, err := b.store.APITokenByID(ctx, bootstrapMachineTokenID())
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
	exists, err := b.authority.MachineCredentialExists(ctx, token.ID)
	if err != nil {
		return bootstrapFailure(ctx, "validate service-account identity", err)
	}
	if !exists {
		return ErrBootstrapCompletion
	}
	return nil
}
