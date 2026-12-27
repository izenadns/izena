package serviceaccount

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

type personalTokenRepository interface {
	tokenRepository
	APITokenByID(context.Context, uuid.UUID) (db.APITokenRecord, error)
	ListAPITokensByUser(context.Context, uuid.UUID) ([]db.APITokenRecord, error)
	ReplaceAPITokenGrants(context.Context, uuid.UUID, []db.CredentialGrant) (db.APITokenRecord, error)
	ResourceParents(context.Context, []db.ParentRef) (map[db.ParentRef]uuid.UUID, error)
}

type credentialRelationships interface {
	ValidateCredentialGrants(context.Context, uuid.UUID, []db.CredentialGrant, map[db.ParentRef]uuid.UUID) error
}

type PersonalTokenService struct {
	tokens        personalTokenRepository
	relationships credentialRelationships
	authority     CredentialAuthority
	locker        locking.Locker
}

func NewPersonalTokenService(tokens personalTokenRepository, relationships credentialRelationships, authority CredentialAuthority, locker locking.Locker) (*PersonalTokenService, error) {
	if tokens == nil || relationships == nil || authority == nil || locker == nil {
		return nil, ErrInvalidAPIToken
	}
	return &PersonalTokenService{tokens: tokens, relationships: relationships, authority: authority, locker: locker}, nil
}

func personalTokenOwner(ctx context.Context, requireRevalidation bool) (uuid.UUID, error) {
	if err := ctx.Err(); err != nil {
		return uuid.Nil, err
	}
	user, ok := session.VerifiedBrowserUser(ctx, requireRevalidation)
	if !ok || user.MustChangePassword {
		return uuid.Nil, authz.ErrForbidden
	}
	return user.ID, nil
}

func (s *PersonalTokenService) List(ctx context.Context) ([]db.APITokenRecord, error) {
	id, err := personalTokenOwner(ctx, false)
	if err != nil {
		return nil, err
	}
	return s.tokens.ListAPITokensByUser(ctx, id)
}

func (s *PersonalTokenService) Create(ctx context.Context, name string, grants []db.CredentialGrant) (APITokenCreation, error) {
	name, err := NormalizeName(name)
	if err != nil {
		return APITokenCreation{}, ErrInvalidAPIToken
	}
	var result APITokenCreation
	err = s.locker.Lock(ctx, func(ctx context.Context) error {
		owner, err := personalTokenOwner(ctx, true)
		if err != nil {
			return err
		}
		if err := s.validateGrants(ctx, owner, grants); err != nil {
			return err
		}
		result, err = issueCredential(ctx, s.tokens, s.authority, db.APITokenRecord{
			UserID: owner, Name: name, Grants: grants,
		})
		return err
	})
	return result, err
}

func (s *PersonalTokenService) validateGrants(ctx context.Context, ownerID uuid.UUID, grants []db.CredentialGrant) error {
	refs, err := authz.CredentialGrantParents(grants)
	if err != nil {
		return ErrInvalidAPIToken
	}
	parents, err := s.tokens.ResourceParents(ctx, refs)
	if err != nil {
		return errors.Join(authz.ErrAuthorizationStore, err)
	}
	err = s.relationships.ValidateCredentialGrants(ctx, ownerID, grants, parents)
	if errors.Is(err, authz.ErrInvalidCredentialGrant) {
		return ErrInvalidAPIToken
	}
	return err
}

func (s *PersonalTokenService) ReplaceGrants(ctx context.Context, id uuid.UUID, grants []db.CredentialGrant) (db.APITokenRecord, error) {
	var result db.APITokenRecord
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		record, err := s.ownedMutableToken(ctx, id)
		if err != nil {
			return err
		}
		if err := s.validateGrants(ctx, record.UserID, grants); err != nil {
			return err
		}
		result, err = s.tokens.ReplaceAPITokenGrants(ctx, id, grants)
		return err
	})
	return result, err
}

func (s *PersonalTokenService) SetStatus(ctx context.Context, id uuid.UUID, enabled bool) (db.APITokenRecord, error) {
	var result db.APITokenRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		record, err := s.ownedMutableToken(lockContext, id)
		if err != nil {
			return err
		}
		status := db.APITokenDisabled
		if enabled {
			status = db.APITokenActive
		}
		result, err = changeCredentialStatus(lockContext, s.tokens, s.authority, record, status)
		return err
	})
	return result, err
}

func (s *PersonalTokenService) Delete(ctx context.Context, id uuid.UUID) error {
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		owner, err := personalTokenOwner(lockContext, true)
		if err != nil {
			return err
		}
		_, err = changeCredentialStatus(lockContext, s.tokens, s.authority, db.APITokenRecord{ID: id, UserID: owner}, db.APITokenRevoking)
		return err
	})
}

func (s *PersonalTokenService) ownedMutableToken(ctx context.Context, id uuid.UUID) (db.APITokenRecord, error) {
	owner, err := personalTokenOwner(ctx, true)
	if err != nil {
		return db.APITokenRecord{}, err
	}
	record, err := s.tokens.APITokenByID(ctx, id)
	if err != nil {
		return db.APITokenRecord{}, err
	}
	if record.UserID != owner {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	if !record.Status.Mutable() {
		return db.APITokenRecord{}, ErrTokenLifecycleConflict
	}
	return record, nil
}
