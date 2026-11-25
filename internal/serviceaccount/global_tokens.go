package serviceaccount

import (
	"context"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type globalTokenRepository interface {
	tokenRepository
	ListAPITokensByServiceAccount(context.Context, uuid.UUID) ([]db.APITokenRecord, error)
	ServiceAccountTokenState(ctx context.Context, accountID, tokenID uuid.UUID) (accountStatus string, tokenStatus db.APITokenStatus, lastUsable bool, err error)
}

func (s *GlobalService) ListTokens(ctx context.Context, actor authz.Principal, accountID uuid.UUID) ([]db.APITokenRecord, error) {
	if accountID == uuid.Nil {
		return nil, ErrInvalidAPIToken
	}
	if _, err := s.Get(ctx, actor, accountID); err != nil {
		return nil, err
	}
	return s.tokens.ListAPITokensByServiceAccount(ctx, accountID)
}

func (s *GlobalService) CreateToken(ctx context.Context, actor authz.Principal, accountID uuid.UUID, name string) (APITokenCreation, error) {
	if accountID == uuid.Nil {
		return APITokenCreation{}, ErrInvalidAPIToken
	}
	name, err := NormalizeName(name)
	if err != nil {
		return APITokenCreation{}, ErrInvalidAPIToken
	}
	var result APITokenCreation
	err = s.locker.Lock(ctx, func(lockContext context.Context) error {
		account, err := s.Get(lockContext, actor, accountID)
		if err != nil {
			return err
		}
		if account.Status != "active" {
			return ErrServiceAccountStatusConflict
		}
		result, err = issueCredential(lockContext, s.tokens, s.credentials, db.APITokenRecord{ServiceAccountID: accountID, Name: name})
		return err
	})
	return result, err
}

func (s *GlobalService) SetTokenStatus(ctx context.Context, actor authz.Principal, accountID, tokenID uuid.UUID, enabled bool) (db.APITokenRecord, error) {
	status := db.APITokenDisabled
	if enabled {
		status = db.APITokenActive
	}
	return s.changeTokenStatus(ctx, actor, accountID, tokenID, status)
}

func (s *GlobalService) DeleteToken(ctx context.Context, actor authz.Principal, accountID, tokenID uuid.UUID) error {
	_, err := s.changeTokenStatus(ctx, actor, accountID, tokenID, db.APITokenRevoking)
	return err
}

func (s *GlobalService) changeTokenStatus(ctx context.Context, actor authz.Principal, accountID, tokenID uuid.UUID, status db.APITokenStatus) (db.APITokenRecord, error) {
	if accountID == uuid.Nil || tokenID == uuid.Nil {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	var result db.APITokenRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		accountStatus, tokenStatus, lastUsable, err := s.tokens.ServiceAccountTokenState(lockContext, accountID, tokenID)
		if err != nil {
			return err
		}
		if status != db.APITokenRevoking && (!tokenStatus.Mutable() || accountStatus == db.IdentityStatusDeleting) {
			return ErrTokenLifecycleConflict
		}
		if status == db.APITokenActive && accountStatus != "active" {
			return ErrServiceAccountStatusConflict
		}
		if status != db.APITokenActive && lastUsable {
			if err := s.relationships.EnsureAdministrationRetainedAfterRemoval(lockContext, authz.ServiceAccount(accountID), &lastUsable); err != nil {
				return err
			}
		}
		result, err = changeCredentialStatus(lockContext, s.tokens, s.credentials, db.APITokenRecord{ID: tokenID, ServiceAccountID: accountID}, status)
		return err
	})
	return result, err
}
