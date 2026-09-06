package serviceaccount

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

type credentialAccessRetention interface {
	EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal) error
}

type globalTokenRepository interface {
	tokenRepository
	accountCredentials
	ServiceAccountTokenState(ctx context.Context, accountID, tokenID uuid.UUID) (string, db.APITokenStatus, error)
	ServiceAccountHasUsableCredential(context.Context, uuid.UUID, uuid.UUID) (bool, error)
}

// GlobalTokenService manages credentials for directory service accounts. Token
// metadata is project-owned; the token secret is returned exactly once.
type GlobalTokenService struct {
	accounts   AccountReader
	tokens     globalTokenRepository
	authorizer GlobalSystemAuthorizer
	locker     locking.Locker
	authority  CredentialAuthority
	retention  credentialAccessRetention
}

func NewGlobalTokenService(accounts AccountReader, tokens globalTokenRepository, authorizer GlobalSystemAuthorizer, locker locking.Locker, authority CredentialAuthority, retention credentialAccessRetention) (*GlobalTokenService, error) {
	if accounts == nil || tokens == nil || authorizer == nil || locker == nil || authority == nil || retention == nil {
		return nil, ErrInvalidAPIToken
	}
	return &GlobalTokenService{accounts: accounts, tokens: tokens, authorizer: authorizer, locker: locker, authority: authority, retention: retention}, nil
}

func (s *GlobalTokenService) List(ctx context.Context, actor authz.Principal, accountID uuid.UUID) ([]APIToken, error) {
	if accountID == uuid.Nil {
		return nil, ErrInvalidAPIToken
	}
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return nil, err
	}
	if _, err := s.accounts.GlobalServiceAccountByID(ctx, accountID); err != nil {
		return nil, err
	}
	rows, err := s.tokens.ListAPITokensByServiceAccount(ctx, accountID)
	if err != nil {
		return nil, err
	}
	result := make([]APIToken, 0, len(rows))
	for _, row := range rows {
		result = append(result, tokenMetadata(row))
	}
	return result, nil
}

func (s *GlobalTokenService) Create(ctx context.Context, actor authz.Principal, accountID uuid.UUID, name string) (APITokenCreation, error) {
	if accountID == uuid.Nil {
		return APITokenCreation{}, ErrInvalidAPIToken
	}
	name, err := NormalizeName(name)
	if err != nil {
		return APITokenCreation{}, ErrInvalidAPIToken
	}
	var result APITokenCreation
	err = s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		account, err := s.accounts.GlobalServiceAccountByID(lockContext, accountID)
		if err != nil {
			return err
		}
		if account.Status != "active" {
			return ErrServiceAccountStatusConflict
		}
		created, credential, err := issueCredential(lockContext, s.tokens, s.authority, db.APITokenRecord{ServiceAccountID: accountID, Name: name})
		if err != nil {
			return err
		}
		result = APITokenCreation{Metadata: tokenMetadata(created), Credential: credential}
		return nil
	})
	return result, err
}

func (s *GlobalTokenService) SetStatus(ctx context.Context, actor authz.Principal, accountID, tokenID uuid.UUID, enabled bool) (APIToken, error) {
	if accountID == uuid.Nil || tokenID == uuid.Nil {
		return APIToken{}, db.ErrAPITokenNotFound
	}
	var result APIToken
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		accountStatus, tokenStatus, err := s.tokens.ServiceAccountTokenState(lockContext, accountID, tokenID)
		if err != nil {
			return err
		}
		if !tokenStatus.Mutable() || accountStatus == db.IdentityStatusDeleting {
			return ErrTokenLifecycleConflict
		}
		if enabled && accountStatus != "active" {
			return ErrServiceAccountStatusConflict
		}
		var updated db.APITokenRecord
		if enabled {
			updated, err = s.tokens.EnableAPIToken(lockContext, tokenID)
		} else {
			if err := s.retainAccountAccess(lockContext, accountID, tokenID, accountStatus == "active" && tokenStatus == db.APITokenActive); err != nil {
				return err
			}
			updated, err = s.tokens.DisableAPIToken(lockContext, tokenID, time.Now().UTC())
		}
		if err != nil {
			return err
		}
		result = tokenMetadata(updated)
		return nil
	})
	return result, err
}

func (s *GlobalTokenService) Delete(ctx context.Context, actor authz.Principal, accountID, tokenID uuid.UUID) error {
	if accountID == uuid.Nil || tokenID == uuid.Nil {
		return db.ErrAPITokenNotFound
	}
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		accountStatus, tokenStatus, err := s.tokens.ServiceAccountTokenState(lockContext, accountID, tokenID)
		if err != nil {
			return err
		}
		if err := s.retainAccountAccess(lockContext, accountID, tokenID, accountStatus == "active" && tokenStatus == db.APITokenActive); err != nil {
			return err
		}
		return deleteCredential(lockContext, s.tokens, s.authority, tokenID, time.Now().UTC())
	})
}

// retainAccountAccess runs under the shared mutation lock. Only removal of an
// active account's last enabled credential makes that principal unavailable.
func (s *GlobalTokenService) retainAccountAccess(ctx context.Context, accountID, tokenID uuid.UUID, tokenUsable bool) error {
	if !tokenUsable {
		return nil
	}
	enabled, err := s.tokens.ServiceAccountHasUsableCredential(ctx, accountID, tokenID)
	if err != nil || enabled {
		return err
	}
	return s.retention.EnsureAdministrationRetainedAfterRemoval(ctx, authz.ServiceAccount(accountID.String()))
}
