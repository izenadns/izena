package serviceaccount

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

const (
	DefaultGlobalPageSize = 50
	MaxGlobalPageSize     = 100
	MaxGlobalSearchLength = 128
)

var (
	ErrGlobalServiceAccountUnavailable = errors.New("global service-account repository unavailable")
	ErrInvalidGlobalServiceAccount     = errors.New("invalid global service-account input")
	ErrServiceAccountStatusConflict    = errors.New("service account status conflicts with current state")
)

type GlobalServiceAccountPage struct {
	Items  []db.ServiceAccountRecord
	Total  int64
	Limit  int
	Offset int
}

// GlobalRepository is the persistence boundary for directory
// service-account metadata. Global accounts deliberately have no environment
// owner; grants are held in OpenFGA.
type GlobalRepository interface {
	CreateGlobalServiceAccount(context.Context, db.ServiceAccountRecord) (db.ServiceAccountRecord, error)
	GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error)
	ListGlobalServiceAccounts(context.Context, string, int, int) ([]db.ServiceAccountRecord, int64, error)
	UpdateGlobalServiceAccount(context.Context, db.ServiceAccountRecord) (db.ServiceAccountRecord, error)
	SetGlobalServiceAccountStatus(context.Context, uuid.UUID, string, *time.Time) (db.ServiceAccountRecord, error)
	DeleteGlobalServiceAccount(context.Context, uuid.UUID) error
}

type GlobalSystemAuthorizer interface {
	RequireGlobalAdministrator(context.Context, authz.Principal) error
}

type Relationships interface {
	DeletePrincipalGrants(context.Context, authz.Principal) error
	EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal, *bool) error
}

// GlobalService manages directory service accounts and their Dex credentials.
type GlobalService struct {
	repository    GlobalRepository
	tokens        globalTokenRepository
	authorizer    GlobalSystemAuthorizer
	relationships Relationships
	locker        locking.Locker
	credentials   CredentialAuthority
}

func NewGlobalService(repository GlobalRepository, tokens globalTokenRepository, authorizer GlobalSystemAuthorizer, locker locking.Locker, relationships Relationships, credentials CredentialAuthority) (*GlobalService, error) {
	if repository == nil || tokens == nil || authorizer == nil || locker == nil || relationships == nil || credentials == nil {
		return nil, ErrGlobalServiceAccountUnavailable
	}
	return &GlobalService{repository: repository, tokens: tokens, authorizer: authorizer, relationships: relationships, locker: locker, credentials: credentials}, nil
}

func (s *GlobalService) List(ctx context.Context, actor authz.Principal, search string, limit, offset int) (GlobalServiceAccountPage, error) {
	search = strings.TrimSpace(search)
	if !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') || utf8.RuneCountInString(search) > MaxGlobalSearchLength || limit < 0 || limit > MaxGlobalPageSize || offset < 0 || offset > math.MaxInt32 {
		return GlobalServiceAccountPage{}, ErrInvalidGlobalServiceAccount
	}
	if limit == 0 {
		limit = DefaultGlobalPageSize
	}
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return GlobalServiceAccountPage{}, err
	}
	items, total, err := s.repository.ListGlobalServiceAccounts(ctx, search, limit, offset)
	if err != nil {
		return GlobalServiceAccountPage{}, err
	}
	if items == nil {
		items = []db.ServiceAccountRecord{}
	}
	return GlobalServiceAccountPage{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

func (s *GlobalService) Create(ctx context.Context, actor authz.Principal, name, description string) (db.ServiceAccountRecord, error) {
	name, err := NormalizeName(name)
	if err != nil {
		return db.ServiceAccountRecord{}, ErrInvalidGlobalServiceAccount
	}
	description = strings.TrimSpace(description)
	if strings.ContainsRune(description, '\x00') || utf8.RuneCountInString(description) > 1000 {
		return db.ServiceAccountRecord{}, ErrInvalidGlobalServiceAccount
	}
	var result db.ServiceAccountRecord
	err = s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		now := time.Now().UTC()
		record, err := s.repository.CreateGlobalServiceAccount(lockContext, db.ServiceAccountRecord{ID: uuid.New(), Name: name, Description: description, Status: "active", CreatedAt: now, UpdatedAt: now})
		if err != nil {
			return err
		}
		result = record
		return nil
	})
	return result, err
}

func (s *GlobalService) Get(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.ServiceAccountRecord, error) {
	if id == uuid.Nil {
		return db.ServiceAccountRecord{}, ErrInvalidGlobalServiceAccount
	}
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return db.ServiceAccountRecord{}, err
	}
	record, err := s.repository.GlobalServiceAccountByID(ctx, id)
	if err != nil {
		return db.ServiceAccountRecord{}, err
	}
	return record, nil
}

func (s *GlobalService) Update(ctx context.Context, actor authz.Principal, id uuid.UUID, name, description *string) (db.ServiceAccountRecord, error) {
	if id == uuid.Nil || name == nil && description == nil {
		return db.ServiceAccountRecord{}, ErrInvalidGlobalServiceAccount
	}
	var result db.ServiceAccountRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		current, err := s.accountForUpdate(lockContext, actor, id)
		if err != nil {
			return err
		}
		if name != nil {
			current.Name, err = NormalizeName(*name)
			if err != nil {
				return ErrInvalidGlobalServiceAccount
			}
		}
		if description != nil {
			current.Description = strings.TrimSpace(*description)
			if strings.ContainsRune(current.Description, '\x00') || utf8.RuneCountInString(current.Description) > 1000 {
				return ErrInvalidGlobalServiceAccount
			}
		}
		current.UpdatedAt = time.Now().UTC()
		updated, err := s.repository.UpdateGlobalServiceAccount(lockContext, current)
		if err != nil {
			return err
		}
		result = updated
		return nil
	})
	return result, err
}

func (s *GlobalService) SetStatus(ctx context.Context, actor authz.Principal, id uuid.UUID, enabled bool) (db.ServiceAccountRecord, error) {
	if id == uuid.Nil {
		return db.ServiceAccountRecord{}, ErrInvalidGlobalServiceAccount
	}
	if !enabled && actor.Identity() == authz.ServiceAccount(id) {
		return db.ServiceAccountRecord{}, authz.ErrForbidden
	}
	var result db.ServiceAccountRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		current, err := s.accountForUpdate(lockContext, actor, id)
		if err != nil {
			return err
		}
		status := "disabled"
		if enabled {
			status = "active"
		}
		if current.Status == status {
			result = current
			return nil
		}
		var disabledAt *time.Time
		if !enabled {
			if err := s.relationships.EnsureAdministrationRetainedAfterRemoval(lockContext, authz.ServiceAccount(id), nil); err != nil {
				return err
			}
			now := time.Now().UTC()
			disabledAt = &now
		}
		updated, err := s.repository.SetGlobalServiceAccountStatus(lockContext, id, status, disabledAt)
		if err != nil {
			return err
		}
		result = updated
		return nil
	})
	return result, err
}

func (s *GlobalService) accountForUpdate(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.ServiceAccountRecord, error) {
	account, err := s.Get(ctx, actor, id)
	if err != nil {
		return db.ServiceAccountRecord{}, err
	}
	if account.Status == db.IdentityStatusDeleting {
		return db.ServiceAccountRecord{}, ErrServiceAccountStatusConflict
	}
	return account, nil
}

// NormalizeName applies the name rules shared by directory and bootstrap identities.
func NormalizeName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsRune(value, '\x00') || utf8.RuneCountInString(value) > 128 {
		return "", ErrInvalidGlobalServiceAccount
	}
	return value, nil
}

func (s *GlobalService) Delete(ctx context.Context, actor authz.Principal, id uuid.UUID) error {
	if id == uuid.Nil {
		return ErrInvalidGlobalServiceAccount
	}
	principal := authz.ServiceAccount(id)
	if actor.Identity() == principal {
		return authz.ErrForbidden
	}
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		account, err := s.Get(lockContext, actor, id)
		if err != nil {
			return err
		}
		tokens, err := s.tokens.ListAPITokensByServiceAccount(lockContext, id)
		if err != nil {
			return err
		}
		eligible := account.Status == "active" && slices.ContainsFunc(tokens, func(token db.APITokenRecord) bool {
			return token.Status == db.APITokenActive
		})
		if err := s.relationships.EnsureAdministrationRetainedAfterRemoval(lockContext, principal, &eligible); err != nil {
			return err
		}
		now := time.Now().UTC()
		if _, err := s.repository.SetGlobalServiceAccountStatus(lockContext, id, db.IdentityStatusDeleting, &now); err != nil {
			return err
		}
		if err := s.relationships.DeletePrincipalGrants(lockContext, principal); err != nil {
			return err
		}
		if err := RevokeOwnerCredentials(lockContext, s.credentials, tokens); err != nil {
			return err
		}
		return s.repository.DeleteGlobalServiceAccount(lockContext, id)
	})
}

var _ GlobalRepository = (*db.Pool)(nil)
