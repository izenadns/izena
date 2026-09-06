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

type APIToken struct {
	ID               uuid.UUID
	ServiceAccountID uuid.UUID
	Name             string
	CreatedAt        time.Time
	Status           db.APITokenStatus
	DisabledAt       *time.Time
}

type APITokenCreation struct {
	Metadata   APIToken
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
	CreateAPIToken(context.Context, db.APITokenRecord) (db.APITokenRecord, error)
	PublishAPIToken(context.Context, uuid.UUID) (db.APITokenRecord, error)
	DisableAPIToken(context.Context, uuid.UUID, time.Time) (db.APITokenRecord, error)
	EnableAPIToken(context.Context, uuid.UUID) (db.APITokenRecord, error)
	BeginAPITokenRevocation(context.Context, uuid.UUID, time.Time) error
	DeleteAPIToken(context.Context, uuid.UUID) error
}

func issueCredential(ctx context.Context, tokens tokenRepository, authority CredentialAuthority, record db.APITokenRecord) (db.APITokenRecord, MachineCredential, error) {
	record.ID = uuid.New()
	record.CreatedAt = time.Now().UTC()
	record.Status = db.APITokenProvisioning
	if _, err := tokens.CreateAPIToken(ctx, record); err != nil {
		return db.APITokenRecord{}, MachineCredential{}, err
	}

	credential, err := authority.CreateMachineCredential(ctx, record.ID)
	if err != nil {
		return db.APITokenRecord{}, MachineCredential{}, err
	}
	published, err := tokens.PublishAPIToken(ctx, record.ID)
	if err != nil {
		return db.APITokenRecord{}, MachineCredential{}, err
	}
	return published, credential, nil
}

func tokenMetadata(record db.APITokenRecord) APIToken {
	return APIToken{ID: record.ID, ServiceAccountID: record.ServiceAccountID, Name: record.Name, CreatedAt: record.CreatedAt, Status: record.Status, DisabledAt: copyTime(record.DisabledAt)}
}

func copyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := value.UTC()
	return &copy
}

// Revocation is irreversible as soon as Izena records the intent. If either
// later step fails, repeating deletion resumes it without permitting enable.
func deleteCredential(ctx context.Context, tokens tokenRepository, authority CredentialRevoker, id uuid.UUID, now time.Time) error {
	if err := tokens.BeginAPITokenRevocation(ctx, id, now); err != nil {
		return err
	}
	if err := authority.RevokeMachineCredential(ctx, id); err != nil {
		return err
	}
	return tokens.DeleteAPIToken(ctx, id)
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
