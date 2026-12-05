// Package identity owns Izena user records and delegates local passwords to
// the embedded Dex adapter.
package identity

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

var ErrInvalidUser = errors.New("invalid user")

var (
	ErrUserNotFound        = db.ErrUserNotFound
	ErrUserExists          = db.ErrUserConflict
	ErrInvalidUserInput    = errors.New("invalid user input")
	ErrUserProvisioning    = errors.New("user provisioning failed")
	ErrProviderManaged     = errors.New("user is managed by its identity provider")
	ErrProviderUnavailable = errors.New("identity provider is not enabled")
)

// Users is the project-owned persistence port used by bootstrap and identity
// services. The database implementation contains all generated SQL.
type Users interface {
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
	CreateUser(context.Context, db.UserRecord) (db.UserRecord, error)
	SetUserMustChangePassword(context.Context, uuid.UUID, bool) error
	SetUserStatus(context.Context, uuid.UUID, string, *time.Time) (db.UserRecord, error)
}

// Repository is the project-owned user administration persistence port. It
// exposes only sanitized user records; credential material remains in Dex.
type Repository interface {
	Users
	CreateExternalIdentityReservation(context.Context, db.UserRecord) (db.UserRecord, error)
	ListUsers(context.Context, string, string, int, int) ([]db.UserRecord, int64, error)
	SetLocalUserDisplayName(context.Context, uuid.UUID, string) (db.UserRecord, error)
	DeleteUser(context.Context, uuid.UUID) error
}

// Directory projects verified identities and checks administrator eligibility.
type Directory struct {
	pool      *db.Pool
	providers []string
}

func NewDirectory(pool *db.Pool, providers []string) (*Directory, error) {
	if pool == nil {
		return nil, ErrInvalidUser
	}
	return &Directory{pool: pool, providers: slices.Clone(providers)}, nil
}

// ResolveIdentity projects a cryptographically verified Dex result. A verified
// email can claim a precreated reservation for the same provider.
func (r *Directory) ResolveIdentity(ctx context.Context, verified claims.Identity) (db.UserRecord, error) {
	if !verified.Valid() {
		return db.UserRecord{}, ErrInvalidUser
	}
	if verified.Provider == "local" {
		id, err := uuid.Parse(verified.AccountID)
		if err != nil || id == uuid.Nil {
			return db.UserRecord{}, ErrInvalidUser
		}
		user, err := r.pool.UserByID(ctx, id)
		if err != nil {
			return db.UserRecord{}, err
		}
		if user.IdentityProvider != "local" {
			return db.UserRecord{}, db.ErrUserConflict
		}
		return user, nil
	}
	normalizedEmail, err := validateUserFields(verified.Email, verified.DisplayName)
	if err != nil {
		return db.UserRecord{}, err
	}
	return r.pool.ResolveExternalIdentity(ctx, db.ExternalIdentity{
		UpstreamKey:     claims.UpstreamKey(verified.Issuer, verified.Provider, verified.AccountID),
		Provider:        verified.Provider,
		Email:           verified.Email,
		NormalizedEmail: normalizedEmail,
		DisplayName:     verified.DisplayName,
		EmailVerified:   verified.EmailVerified,
	})
}

func (r *Directory) PrincipalEligibleForRetention(ctx context.Context, principal authz.Principal) (bool, error) {
	if principal.ID == uuid.Nil || principal.CredentialID != uuid.Nil {
		return false, ErrInvalidUser
	}
	switch principal.Kind {
	case authz.PrincipalServiceAccount:
		return r.pool.ServiceAccountHasUsableCredential(ctx, principal.ID)
	case authz.PrincipalUser:
		user, err := r.pool.UserByID(ctx, principal.ID)
		if err != nil {
			return false, err
		}
		return userEligibleForRetention(user, r.providers), nil
	default:
		return false, ErrInvalidUser
	}
}

func userEligibleForRetention(user db.UserRecord, providers []string) bool {
	return user.Status == "active" && slices.Contains(providers, user.IdentityProvider) &&
		(user.IdentityProvider == "local" || len(user.UpstreamKey) != 0)
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
