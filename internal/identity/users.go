package identity

import (
	"context"
	"errors"
	"math"
	"net/mail"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

const (
	DefaultUserPageSize = 50
	MaxUserPageSize     = 100
	MaxUserSearchLength = 128
	MaxDisplayNameRunes = 200
)

var ErrUserDeleting = errors.New("user deletion is in progress")

// SystemAuthorizer is the narrow authorization port used by user
// administration. The service never trusts a transport-provided role.
type SystemAuthorizer interface {
	RequireGlobalAdministrator(context.Context, authz.Principal) error
}

// SessionRevoker is kept separate from the user repository so session storage
// remains an authentication concern.
type SessionRevoker interface {
	DeleteUserSessions(context.Context, uuid.UUID) error
}

type PasswordSecurity struct {
	Locker   locking.Locker
	Sessions SessionRevoker
}

type Provider struct{ ID, Kind string }

type UserPage struct {
	Items  []db.UserRecord
	Total  int64
	Limit  int
	Offset int
}

// UserService owns user administration use cases and exposes only project
// records. HTTP/generated API models are mapped at the transport boundary.
type UserService struct {
	users            Repository
	passwords        PasswordManager
	authorizer       SystemAuthorizer
	relationships    UserRelationships
	revoker          SessionRevoker
	providers        []Provider
	locker           locking.Locker
	passwordSessions SessionRevoker
}

func NewUserService(users Repository, passwords PasswordManager, authorizer SystemAuthorizer, relationships UserRelationships, revoker SessionRevoker, providers []Provider, security PasswordSecurity) (*UserService, error) {
	if users == nil || passwords == nil || authorizer == nil || relationships == nil || revoker == nil || security.Locker == nil || security.Sessions == nil {
		return nil, ErrInvalidUser
	}
	return &UserService{
		users: users, passwords: passwords, authorizer: authorizer,
		relationships: relationships, revoker: revoker, providers: slices.Clone(providers), locker: security.Locker, passwordSessions: security.Sessions,
	}, nil
}

func (s *UserService) EnabledProviderKinds() []string {
	seen := make(map[string]bool)
	for _, provider := range s.providers {
		if provider.Kind == "local" || provider.Kind == "oidc" || provider.Kind == "ldap" {
			seen[provider.Kind] = true
		}
	}
	result := make([]string, 0, len(seen))
	for _, kind := range []string{"local", "oidc", "ldap"} {
		if seen[kind] {
			result = append(result, kind)
		}
	}
	return result
}

func (s *UserService) CreateWithProvider(ctx context.Context, actor authz.Principal, email, displayName, kind string, password []byte) (db.UserRecord, error) {
	if kind == "local" && !providerEnabled(s.providers, "local") {
		return db.UserRecord{}, ErrProviderUnavailable
	}
	var result db.UserRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		var err error
		result, err = s.createWithProviderLocked(lockContext, actor, email, displayName, kind, password)
		return err
	})
	return result, err
}

func (s *UserService) createWithProviderLocked(ctx context.Context, actor authz.Principal, email, displayName, kind string, password []byte) (db.UserRecord, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return db.UserRecord{}, err
	}
	if kind == "local" {
		return s.createLocalUser(ctx, email, displayName, password)
	}
	if kind != "oidc" && kind != "ldap" || len(password) != 0 {
		return db.UserRecord{}, ErrInvalidUserInput
	}
	connectorIDs := make([]string, 0, len(s.providers))
	for _, provider := range s.providers {
		if provider.Kind != kind {
			continue
		}
		connectorIDs = append(connectorIDs, provider.ID)
	}
	if len(connectorIDs) == 0 {
		return db.UserRecord{}, ErrProviderUnavailable
	}
	normalizedEmail, err := validateUserFields(email, displayName)
	if err != nil {
		return db.UserRecord{}, err
	}
	created, err := s.users.CreateExternalIdentityReservation(ctx, db.UserRecord{
		ID: uuid.New(), Email: email, NormalizedEmail: normalizedEmail,
		DisplayName: displayName, Status: "active", IdentityProviderKind: kind,
	}, connectorIDs)
	if err != nil {
		return db.UserRecord{}, userRepositoryError(err)
	}
	return created, nil
}

func providerEnabled(providers []Provider, kind string) bool {
	return slices.ContainsFunc(providers, func(provider Provider) bool {
		return provider.Kind == kind
	})
}

func (s *UserService) List(ctx context.Context, actor authz.Principal, search, status string, limit, offset int) (UserPage, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return UserPage{}, err
	}
	search = strings.TrimSpace(search)
	if !utf8.ValidString(search) || strings.ContainsRune(search, '\x00') || utf8.RuneCountInString(search) > MaxUserSearchLength || (status != "" && status != "active" && status != "disabled" && status != db.IdentityStatusDeleting) || limit < 0 || limit > MaxUserPageSize || offset < 0 || offset > math.MaxInt32 {
		return UserPage{}, ErrInvalidUserInput
	}
	if limit == 0 {
		limit = DefaultUserPageSize
	}
	items, total, err := s.users.ListUsers(ctx, search, status, limit, offset)
	if err != nil {
		return UserPage{}, userRepositoryError(err)
	}
	return UserPage{Items: items, Total: total, Limit: limit, Offset: offset}, nil
}

func (s *UserService) Get(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.UserRecord, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return db.UserRecord{}, err
	}
	if id == uuid.Nil {
		return db.UserRecord{}, ErrInvalidUserInput
	}
	user, err := s.users.UserByID(ctx, id)
	if err != nil {
		return db.UserRecord{}, userRepositoryError(err)
	}
	return user, nil
}

func (s *UserService) createLocalUser(ctx context.Context, email, displayName string, password []byte) (db.UserRecord, error) {
	normalizedEmail, err := validateUserFields(email, displayName)
	if err != nil {
		return db.UserRecord{}, err
	}
	if err := s.passwords.ValidatePassword(password); err != nil {
		return db.UserRecord{}, err
	}
	requested := db.UserRecord{
		ID: uuid.New(), Email: email, NormalizedEmail: normalizedEmail,
		DisplayName: displayName, Status: "disabled", MustChangePassword: true,
		IdentityProvider: "local", IdentityProviderKind: "local",
	}
	created, err := s.users.CreateUser(ctx, requested)
	if err != nil {
		return db.UserRecord{}, userRepositoryError(err)
	}
	identity := LocalIdentity{UserID: created.ID.String(), Email: created.Email}
	if err := s.passwords.Create(ctx, identity, password); err != nil {
		if errors.Is(err, ErrIdentityExists) {
			return db.UserRecord{}, errors.Join(ErrUserExists, s.users.DeleteUser(ctx, created.ID))
		}
		return db.UserRecord{}, userPasswordError(err)
	}
	return activateUser(ctx, s.users, s.passwords, created)
}

// UpdateDisplayName changes the local directory label without writing to Dex.
func (s *UserService) UpdateDisplayName(ctx context.Context, actor authz.Principal, id uuid.UUID, displayName string) (db.UserRecord, error) {
	var result db.UserRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		if id == uuid.Nil {
			return ErrInvalidUserInput
		}
		current, err := s.userForMutation(lockContext, id)
		if err != nil {
			return err
		}
		if current.IdentityProvider != "local" {
			return ErrProviderManaged
		}
		if _, err := validateDisplayName(displayName); err != nil {
			return err
		}
		if current.DisplayName == displayName {
			result = current
			return nil
		}
		result, err = s.users.SetLocalUserDisplayName(lockContext, id, displayName)
		return userRepositoryError(err)
	})
	return result, err
}

// ResetPassword revokes existing sessions before issuing a temporary password.
func (s *UserService) ResetPassword(ctx context.Context, actor authz.Principal, id uuid.UUID, password []byte) error {
	return s.locker.Lock(ctx, func(ctx context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
			return err
		}
		if actor.Identity() == authz.User(id.String()) {
			return authz.ErrForbidden
		}
		if id == uuid.Nil {
			return ErrInvalidUserInput
		}
		if err := s.passwords.ValidatePassword(password); err != nil {
			return err
		}
		current, err := s.userForMutation(ctx, id)
		if err != nil {
			return err
		}
		if current.IdentityProvider != "local" {
			return ErrProviderManaged
		}
		if err := s.passwords.RevokeSessions(ctx, id.String()); err != nil {
			return userPasswordError(err)
		}
		if err := s.passwordSessions.DeleteUserSessions(ctx, id); err != nil {
			return err
		}
		if err := s.users.SetUserMustChangePassword(ctx, id, true); err != nil {
			return userRepositoryError(err)
		}
		identity := LocalIdentity{UserID: current.ID.String(), Email: current.Email}
		return userPasswordError(s.passwords.ReplacePassword(ctx, identity, password))
	})
}

func validateUserFields(email, displayName string) (string, error) {
	if _, err := validateDisplayName(displayName); err != nil {
		return "", err
	}
	_, normalized, err := validateEmail(email)
	return normalized, err
}

func validateDisplayName(displayName string) (string, error) {
	if strings.TrimSpace(displayName) != displayName || strings.ContainsRune(displayName, '\x00') || !utf8.ValidString(displayName) || utf8.RuneCountInString(displayName) == 0 || utf8.RuneCountInString(displayName) > MaxDisplayNameRunes {
		return "", ErrInvalidUserInput
	}
	return displayName, nil
}

func validateEmail(email string) (string, string, error) {
	if strings.TrimSpace(email) != email || !utf8.ValidString(email) || len(email) > 320 {
		return "", "", ErrInvalidUserInput
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || strings.ContainsAny(email, "\r\n") {
		return "", "", ErrInvalidUserInput
	}
	return email, normalizeEmail(email), nil
}

func userRepositoryError(err error) error {
	if errors.Is(err, db.ErrUserNotFound) {
		return ErrUserNotFound
	}
	if errors.Is(err, db.ErrUserConflict) {
		return ErrUserExists
	}
	return err
}

func userPasswordError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalidPassword):
		return ErrInvalidPassword
	case errors.Is(err, ErrIdentityExists):
		return ErrUserExists
	default:
		return ErrUserProvisioning
	}
}
