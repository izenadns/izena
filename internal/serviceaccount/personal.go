package serviceaccount

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

type PersonalToken struct {
	Record db.APITokenRecord
	Grants []authz.CredentialGrant
}

type PersonalTokenCreation struct {
	PersonalToken
	Credential MachineCredential
}

type personalTokenRepository interface {
	tokenRepository
	APITokenByID(context.Context, uuid.UUID) (db.APITokenRecord, error)
	ListAPITokensByUser(context.Context, uuid.UUID) ([]db.APITokenRecord, error)
	ReplaceAPITokenGrants(context.Context, uuid.UUID, json.RawMessage) (db.APITokenRecord, error)
}

type credentialRelationships interface {
	ValidateCredentialGrants(context.Context, uuid.UUID, []authz.CredentialGrant) error
}

type CredentialUsers interface {
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
}

type PersonalTokenService struct {
	tokens        personalTokenRepository
	users         CredentialUsers
	relationships credentialRelationships
	authority     CredentialAuthority
	locker        locking.Locker
}

func NewPersonalTokenService(tokens personalTokenRepository, users CredentialUsers, relationships credentialRelationships, authority CredentialAuthority, locker locking.Locker) (*PersonalTokenService, error) {
	if tokens == nil || users == nil || relationships == nil || authority == nil || locker == nil {
		return nil, ErrInvalidAPIToken
	}
	return &PersonalTokenService{tokens: tokens, users: users, relationships: relationships, authority: authority, locker: locker}, nil
}

func (s *PersonalTokenService) authorize(ctx context.Context, actor authz.Principal) (uuid.UUID, error) {
	id, err := uuid.Parse(actor.ID)
	if err != nil || actor.Kind != authz.PrincipalUser || actor.CredentialID != "" {
		return uuid.Nil, authz.ErrForbidden
	}
	user, err := s.users.UserByID(ctx, id)
	if errors.Is(err, db.ErrUserNotFound) {
		return uuid.Nil, authz.ErrForbidden
	}
	if err != nil {
		return uuid.Nil, err
	}
	if user.Status != "active" || user.MustChangePassword {
		return uuid.Nil, authz.ErrForbidden
	}
	return id, nil
}

func (s *PersonalTokenService) List(ctx context.Context, actor authz.Principal) ([]PersonalToken, error) {
	id, err := s.authorize(ctx, actor)
	if err != nil {
		return nil, err
	}
	records, err := s.tokens.ListAPITokensByUser(ctx, id)
	if err != nil {
		return nil, err
	}
	result := make([]PersonalToken, 0, len(records))
	for _, record := range records {
		grants, err := authz.DecodeCredentialGrants(record.Grants)
		if err != nil {
			return nil, err
		}
		result = append(result, PersonalToken{Record: record, Grants: grants})
	}
	return result, nil
}

func (s *PersonalTokenService) Create(ctx context.Context, actor authz.Principal, name string, grants []authz.CredentialGrant) (PersonalTokenCreation, error) {
	name, err := NormalizeName(name)
	if err != nil {
		return PersonalTokenCreation{}, ErrInvalidAPIToken
	}
	var result PersonalTokenCreation
	err = s.locker.Lock(ctx, func(ctx context.Context) error {
		owner, err := s.authorize(ctx, actor)
		if err != nil {
			return err
		}
		if err := s.validateGrants(ctx, owner, grants); err != nil {
			return err
		}
		record, credential, err := issueCredential(ctx, s.tokens, s.authority, db.APITokenRecord{
			UserID: owner, Name: name, Grants: encodeCredentialGrants(grants),
		})
		if err != nil {
			return err
		}
		result = PersonalTokenCreation{PersonalToken: PersonalToken{Record: record, Grants: grants}, Credential: credential}
		return nil
	})
	return result, err
}

func (s *PersonalTokenService) validateGrants(ctx context.Context, ownerID uuid.UUID, grants []authz.CredentialGrant) error {
	err := s.relationships.ValidateCredentialGrants(ctx, ownerID, grants)
	if errors.Is(err, authz.ErrInvalidCredentialGrant) {
		return ErrInvalidAPIToken
	}
	return err
}

func (s *PersonalTokenService) ReplaceGrants(ctx context.Context, actor authz.Principal, id uuid.UUID, grants []authz.CredentialGrant) (PersonalToken, error) {
	var result PersonalToken
	err := s.locker.Lock(ctx, func(ctx context.Context) error {
		owner, err := s.authorize(ctx, actor)
		if err != nil {
			return err
		}
		record, err := s.ownedToken(ctx, owner, id)
		if err != nil {
			return err
		}
		if !record.Status.Mutable() {
			return ErrTokenLifecycleConflict
		}
		if err := s.validateGrants(ctx, owner, grants); err != nil {
			return err
		}
		encoded := encodeCredentialGrants(grants)
		record, err = s.tokens.ReplaceAPITokenGrants(ctx, id, encoded)
		if err != nil {
			return err
		}
		result = PersonalToken{Record: record, Grants: grants}
		return nil
	})
	return result, err
}

func encodeCredentialGrants(grants []authz.CredentialGrant) json.RawMessage {
	if len(grants) == 0 {
		return json.RawMessage(`[]`)
	}
	encoded, _ := json.Marshal(grants)
	return encoded
}

func (s *PersonalTokenService) SetStatus(ctx context.Context, actor authz.Principal, id uuid.UUID, enabled bool) (PersonalToken, error) {
	var result PersonalToken
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		owner, err := s.authorize(lockContext, actor)
		if err != nil {
			return err
		}
		record, err := s.ownedToken(lockContext, owner, id)
		if err != nil {
			return err
		}
		if !record.Status.Mutable() {
			return ErrTokenLifecycleConflict
		}
		grants, err := authz.DecodeCredentialGrants(record.Grants)
		if err != nil {
			return err
		}
		var updated db.APITokenRecord
		if enabled {
			updated, err = s.tokens.EnableAPIToken(lockContext, id)
		} else {
			updated, err = s.tokens.DisableAPIToken(lockContext, id, time.Now().UTC())
		}
		if err != nil {
			return err
		}
		result = PersonalToken{Record: updated, Grants: grants}
		return nil
	})
	return result, err
}

func (s *PersonalTokenService) Delete(ctx context.Context, actor authz.Principal, id uuid.UUID) error {
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		owner, err := s.authorize(lockContext, actor)
		if err != nil {
			return err
		}
		_, err = s.ownedToken(lockContext, owner, id)
		if err != nil {
			return err
		}
		return deleteCredential(lockContext, s.tokens, s.authority, id, time.Now().UTC())
	})
}

func (s *PersonalTokenService) ownedToken(ctx context.Context, owner, id uuid.UUID) (db.APITokenRecord, error) {
	record, err := s.tokens.APITokenByID(ctx, id)
	if err != nil {
		return db.APITokenRecord{}, err
	}
	if record.UserID != owner {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return record, nil
}
