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
	ErrUserNotFound        = errors.New("user not found")
	ErrUserExists          = errors.New("user already exists")
	ErrInvalidUserInput    = errors.New("invalid user input")
	ErrUserProvisioning    = errors.New("user provisioning failed")
	ErrProviderManaged     = errors.New("user is managed by its identity provider")
	ErrProviderUnavailable = errors.New("identity provider is not enabled")
)

// Users is the project-owned persistence port used by bootstrap and identity
// services. The database implementation contains all generated SQL.
type Users interface {
	CountUsers(context.Context) (int64, error)
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
	CreateUser(context.Context, db.UserRecord) (db.UserRecord, error)
	SetUserMustChangePassword(context.Context, uuid.UUID, bool) error
	SetUserStatus(context.Context, uuid.UUID, string, *time.Time) (db.UserRecord, error)
}

// Repository is the project-owned user administration persistence port. It
// exposes only sanitized user records; credential material remains in Dex.
type Repository interface {
	Users
	CreateExternalIdentityReservation(context.Context, db.UserRecord, []string) (db.UserRecord, error)
	ListUsers(context.Context, string, string, int, int) ([]db.UserRecord, int64, error)
	SetLocalUserDisplayName(context.Context, uuid.UUID, string) (db.UserRecord, error)
	DeleteUser(context.Context, uuid.UUID) error
}

// Directory applies identity projection and principal activity policy.
type Directory struct {
	pool      *db.Pool
	providers []Provider
}

func NewDirectory(pool *db.Pool, providers []Provider) (*Directory, error) {
	if pool == nil {
		return nil, ErrInvalidUser
	}
	return &Directory{pool: pool, providers: slices.Clone(providers)}, nil
}

// ResolveIdentity projects only a cryptographically verified Dex result. It
// does not create credentials, link by email, or grant authorization tuples.
func (r *Directory) ResolveIdentity(ctx context.Context, verified claims.Identity) (db.UserRecord, error) {
	if !verified.Valid() {
		return db.UserRecord{}, ErrInvalidUser
	}
	if verified.ConnectorID == "local" {
		user, err := r.pool.UserByID(ctx, verified.UserID)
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
		UpstreamKey:     claims.UpstreamKey(verified.Issuer, verified.ConnectorID, verified.UpstreamID),
		ConnectorID:     verified.ConnectorID,
		ProviderKind:    verified.ProviderKind,
		Email:           verified.Email,
		NormalizedEmail: normalizedEmail,
		DisplayName:     verified.DisplayName,
		EmailVerified:   verified.EmailVerified,
	})
}

func (r *Directory) PrincipalEnabled(ctx context.Context, principal authz.Principal) (bool, error) {
	if principal.CredentialID != "" || principal.Kind != authz.PrincipalUser && principal.Kind != authz.PrincipalServiceAccount {
		return false, ErrInvalidUser
	}
	id, err := uuid.Parse(principal.ID)
	if err != nil {
		return false, ErrInvalidUser
	}
	if principal.Kind == authz.PrincipalServiceAccount {
		account, err := r.pool.GlobalServiceAccountByID(ctx, id)
		if err != nil {
			return false, err
		}
		return account.Status == "active", nil
	}
	user, err := r.pool.UserByID(ctx, id)
	if err != nil {
		return false, err
	}
	return user.Status == "active", nil
}

func (r *Directory) PrincipalEligibleForRetention(ctx context.Context, principal authz.Principal) (bool, error) {
	id, err := uuid.Parse(principal.ID)
	if err != nil || principal.CredentialID != "" {
		return false, ErrInvalidUser
	}
	switch principal.Kind {
	case authz.PrincipalServiceAccount:
		return r.pool.ServiceAccountHasUsableCredential(ctx, id, uuid.Nil)
	case authz.PrincipalUser:
		user, err := r.pool.UserByID(ctx, id)
		if err != nil {
			return false, err
		}
		return user.Status == "active" && allowsSignIn(r.providers, user), nil
	default:
		return false, ErrInvalidUser
	}
}

func allowsSignIn(providers []Provider, user db.UserRecord) bool {
	// Unclaimed reservations are matched by connector kind at their first sign-in.
	if user.IdentityProvider == "" {
		return providerEnabled(providers, user.IdentityProviderKind)
	}
	return slices.Contains(providers, Provider{ID: user.IdentityProvider, Kind: user.IdentityProviderKind})
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
