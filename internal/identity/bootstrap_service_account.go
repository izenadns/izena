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

func (b *Bootstrapper) publishServiceAccount(ctx context.Context, state bootstrapState) error {
	now := time.Now().UTC()
	_, err := b.store.CreateGlobalServiceAccount(ctx, db.ServiceAccountRecord{
		ID: state.accountID, Name: state.accountName, Status: "active", CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return err
	}
	return b.store.CreateAPIToken(ctx, db.APITokenRecord{
		ID: bootstrapMachineTokenID(), ServiceAccountID: state.accountID, Name: "Bootstrap", CreatedAt: now, Status: db.APITokenActive,
	})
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
		return bootstrapFailure(ctx, "load service account", err)
	}
	if account.Status != "active" {
		return nil
	}
	token, err := b.store.APITokenByID(ctx, bootstrapMachineTokenID())
	if errors.Is(err, db.ErrAPITokenNotFound) {
		return nil
	}
	if err != nil {
		return bootstrapFailure(ctx, "load service-account credential", err)
	}
	if token.ServiceAccountID != id {
		return ErrBootstrapCompletion
	}
	if token.Status != db.APITokenActive {
		return nil
	}
	exists, err := b.authority.MachineCredentialExists(ctx, token.ID)
	if err != nil {
		return bootstrapFailure(ctx, "validate service-account credential", err)
	}
	if !exists {
		return ErrBootstrapCompletion
	}
	return nil
}
