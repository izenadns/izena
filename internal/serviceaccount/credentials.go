package serviceaccount

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

var (
	ErrInvalidAPIToken        = errors.New("invalid api token")
	ErrTokenLifecycleConflict = errors.New("token setup or revocation is incomplete")
)

type APITokenCreation struct {
	Metadata   db.APITokenRecord
	Credential MachineCredential
}

type MachineCredential struct {
	AccessToken   secrets.Secret
	ClientSecret  secrets.Secret
	ClientID      string
	TokenEndpoint string
}

type CredentialRevoker interface {
	RevokeMachineCredential(context.Context, uuid.UUID) error
}

// CredentialAuthority issues and revokes credentials through Dex.
type CredentialAuthority interface {
	CredentialRevoker
	CreateMachineCredential(context.Context, uuid.UUID) (MachineCredential, error)
}

type tokenRepository interface {
	CreateAPIToken(context.Context, db.APITokenRecord) error
	SetAPITokenStatus(context.Context, db.APITokenRecord, db.APITokenStatus, time.Time) (db.APITokenRecord, error)
	DeleteAPIToken(context.Context, uuid.UUID) error
}

func issueCredential(ctx context.Context, tokens tokenRepository, authority CredentialAuthority, record db.APITokenRecord) (APITokenCreation, error) {
	record.ID = uuid.New()
	record.CreatedAt = time.Now().UTC()
	record.Status = db.APITokenProvisioning
	if err := tokens.CreateAPIToken(ctx, record); err != nil {
		return APITokenCreation{}, err
	}

	credential, err := authority.CreateMachineCredential(ctx, record.ID)
	if err != nil {
		return APITokenCreation{}, err
	}
	published, err := tokens.SetAPITokenStatus(ctx, record, db.APITokenActive, record.CreatedAt)
	if err != nil {
		return APITokenCreation{}, err
	}
	return APITokenCreation{Metadata: published, Credential: credential}, nil
}

// Revocation is irreversible as soon as Izena records the intent. If either
// later step fails, repeating deletion resumes it without permitting enable.
func changeCredentialStatus(ctx context.Context, tokens tokenRepository, authority CredentialRevoker, target db.APITokenRecord, status db.APITokenStatus) (db.APITokenRecord, error) {
	record, err := tokens.SetAPITokenStatus(ctx, target, status, time.Now().UTC())
	if err != nil || status != db.APITokenRevoking {
		return record, err
	}
	if err := authority.RevokeMachineCredential(ctx, target.ID); err != nil {
		return db.APITokenRecord{}, err
	}
	return db.APITokenRecord{}, tokens.DeleteAPIToken(ctx, target.ID)
}

// RevokeOwnerCredentials deletes the owner's Dex clients while leaving their
// references available to retry an interrupted owner deletion.
func RevokeOwnerCredentials(ctx context.Context, authority CredentialRevoker, tokens []db.APITokenRecord) error {
	for _, token := range tokens {
		if err := authority.RevokeMachineCredential(ctx, token.ID); err != nil {
			return err
		}
	}
	return nil
}
