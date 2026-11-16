package identity

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/serviceaccount"
)

const (
	bootstrapCompletedStateKey      = "bootstrap_completed"
	bootstrapUserStateKey           = "bootstrap_user_id"
	bootstrapEnvironmentStateKey    = "bootstrap_environment_id"
	bootstrapServiceAccountStateKey = "bootstrap_service_account_id"
)

var (
	ErrBootstrapRequired   = errors.New("initial administrator bootstrap is required")
	ErrBootstrapConflict   = errors.New("initial administrator bootstrap conflicts with existing state")
	ErrBootstrapCompletion = errors.New("initial administrator completion state is inconsistent")
	ErrBootstrapFailed     = errors.New("initial administrator bootstrap failed")
)

type StateStore interface {
	LoadState(context.Context, string) ([]byte, error)
	SaveState(context.Context, string, []byte) error
}

type PasswordProvisioner interface {
	passwordActivation
	Create(context.Context, LocalIdentity, []byte) error
	Exists(context.Context, LocalIdentity) (bool, error)
}

type RelationshipProvisioner interface {
	Ensure(context.Context, authz.Principal, authz.Relation, authz.Resource) error
}

type BootstrapLocker interface {
	WithAdvisoryLock(context.Context, int64, func(context.Context) error) error
}

// Bootstrapper creates the first system administrator, default environment and
// OpenFGA ownership relationships. All state changes are idempotent under the
// shared startup lock so a failed attempt can be retried on the next start.
type Bootstrapper struct {
	users          Users
	environments   environment.EnvironmentRepository
	passwords      PasswordProvisioner
	relationships  RelationshipProvisioner
	state          StateStore
	locker         BootstrapLocker
	config         config.BootstrapConfig
	password       []byte
	machine        BootstrapServiceAccount
	providers      []Provider
	startupTimeout time.Duration

	mu        sync.RWMutex
	completed bool
}

// NewBootstrapperWithTimeout constructs a bootstrapper whose database lock and
// all work performed under it are bounded by startupTimeout.
func NewBootstrapperWithTimeout(users Users, environments environment.EnvironmentRepository, passwords PasswordProvisioner, relationships RelationshipProvisioner, state StateStore, locker BootstrapLocker, bootstrapConfig config.BootstrapConfig, password []byte, startupTimeout time.Duration, machine BootstrapServiceAccount, providers []Provider) (*Bootstrapper, error) {
	if users == nil || environments == nil || passwords == nil || relationships == nil || state == nil || locker == nil || machine.Store == nil || machine.Authority == nil {
		return nil, ErrBootstrapFailed
	}
	if bootstrapConfig.AdminEmail == "" && len(password) != 0 {
		return nil, ErrBootstrapConflict
	}
	if bootstrapConfig.ServiceAccountName == "" && len(machine.Secret) != 0 {
		return nil, ErrBootstrapConflict
	}
	machine.Secret = append([]byte(nil), machine.Secret...)
	return &Bootstrapper{
		users:          users,
		environments:   environments,
		passwords:      passwords,
		relationships:  relationships,
		state:          state,
		locker:         locker,
		config:         bootstrapConfig,
		password:       append([]byte(nil), password...),
		machine:        machine,
		providers:      slices.Clone(providers),
		startupTimeout: startupTimeout,
	}, nil
}

func (b *Bootstrapper) Start(ctx context.Context) error {
	if b == nil {
		return ErrBootstrapFailed
	}
	b.mu.RLock()
	completed := b.completed
	b.mu.RUnlock()
	if completed {
		return nil
	}
	startupCtx, cancel := context.WithTimeout(ctx, b.startupTimeout)
	defer cancel()
	if err := startupCtx.Err(); err != nil {
		return errors.Join(ErrBootstrapFailed, err)
	}
	if err := b.locker.WithAdvisoryLock(startupCtx, migrations.AdvisoryLockKey, b.runLocked); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return errors.Join(ErrBootstrapFailed, err)
		}
		return err
	}
	if err := startupCtx.Err(); err != nil {
		return errors.Join(ErrBootstrapFailed, err)
	}
	b.mu.Lock()
	b.completed = true
	clear(b.password)
	b.password = nil
	clear(b.machine.Secret)
	b.machine.Secret = nil
	b.mu.Unlock()
	return nil
}

func (b *Bootstrapper) Close(context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.completed = false
	clear(b.password)
	b.password = nil
	clear(b.machine.Secret)
	b.machine.Secret = nil
	b.mu.Unlock()
	return nil
}

func (b *Bootstrapper) runLocked(ctx context.Context) error {
	state, err := b.state.LoadState(ctx, bootstrapCompletedStateKey)
	if err == nil {
		if string(state) != "true" {
			return ErrBootstrapCompletion
		}
		return b.validateCompletedState(ctx)
	}
	if !errors.Is(err, db.ErrSystemStateNotFound) {
		return bootstrapFailure(ctx, "read completion state", err)
	}

	if b.config.AdminEmail != "" && b.config.ServiceAccountName == "" && !providerEnabled(b.providers, "local") {
		return fmt.Errorf("%w: enable local sign-in or configure a bootstrap service account", ErrBootstrapRequired)
	}
	if b.config.AdminEmail != "" {
		if _, err := validateUserFields(b.config.AdminEmail, b.config.AdminDisplayName); err != nil {
			return bootstrapFailure(ctx, "validate administrator metadata", err)
		}
	}
	if b.config.ServiceAccountName != "" {
		name, err := serviceaccount.NormalizeName(b.config.ServiceAccountName)
		if err != nil {
			return bootstrapFailure(ctx, "validate service-account name", err)
		}
		b.config.ServiceAccountName = name
	}
	if err := b.validateInitialState(ctx); err != nil {
		return err
	}
	principals := make([]authz.Principal, 0, 2)
	if b.config.AdminEmail != "" {
		if len(b.password) == 0 {
			return ErrBootstrapRequired
		}
		user, err := b.ensureBootstrapUser(ctx)
		if err != nil {
			return err
		}
		principals = append(principals, authz.User(user.ID.String()))
	}
	if b.config.ServiceAccountName != "" {
		if len(b.machine.Secret) == 0 {
			return ErrBootstrapRequired
		}
		account, err := b.ensureBootstrapServiceAccount(ctx)
		if err != nil {
			return err
		}
		principals = append(principals, authz.ServiceAccount(account.ID.String()))
	}
	createdEnvironment, err := b.ensureBootstrapEnvironment(ctx)
	if err != nil {
		return bootstrapFailure(ctx, "create default environment", err)
	}
	for _, principal := range principals {
		if err := b.relationships.Ensure(ctx, principal, authz.RelationAdmin, authz.System("global")); err != nil {
			return bootstrapFailure(ctx, "grant system administrator", err)
		}
		if err := b.relationships.Ensure(ctx, principal, authz.RelationOwner, authz.Environment(createdEnvironment.ID.String())); err != nil {
			return bootstrapFailure(ctx, "grant environment owner", err)
		}
	}
	return b.markComplete(ctx)
}

func (b *Bootstrapper) validateInitialState(ctx context.Context) error {
	users, err := b.users.CountUsers(ctx)
	if err != nil {
		return bootstrapFailure(ctx, "count users", err)
	}
	accounts, err := b.machine.Store.CountGlobalServiceAccounts(ctx, "")
	if err != nil {
		return bootstrapFailure(ctx, "count service accounts", err)
	}
	userID, userMarked, err := b.bootstrapID(ctx, bootstrapUserStateKey)
	if err != nil {
		return err
	}
	accountID, accountMarked, err := b.bootstrapID(ctx, bootstrapServiceAccountStateKey)
	if err != nil {
		return err
	}
	_, environmentMarked, err := b.bootstrapID(ctx, bootstrapEnvironmentStateKey)
	if err != nil {
		return err
	}
	if b.config.AdminEmail == "" && b.config.ServiceAccountName == "" {
		if users == 0 && accounts == 0 && !userMarked && !accountMarked && !environmentMarked {
			return ErrBootstrapRequired
		}
		return ErrBootstrapConflict
	}
	if userMarked && b.config.AdminEmail == "" || accountMarked && b.config.ServiceAccountName == "" {
		return ErrBootstrapConflict
	}
	if users > 0 {
		if !userMarked || users != 1 {
			return ErrBootstrapConflict
		}
		if _, err := b.users.UserByID(ctx, userID); err != nil {
			if errors.Is(err, db.ErrUserNotFound) {
				return ErrBootstrapConflict
			}
			return bootstrapFailure(ctx, "load partial administrator", err)
		}
	}
	if accounts > 0 {
		if !accountMarked || accounts != 1 {
			return ErrBootstrapConflict
		}
		if _, err := b.machine.Store.GlobalServiceAccountByID(ctx, accountID); err != nil {
			if errors.Is(err, db.ErrServiceAccountNotFound) {
				return ErrBootstrapConflict
			}
			return bootstrapFailure(ctx, "load partial service account", err)
		}
	}
	environments, err := b.environments.CountEnvironments(ctx)
	if err != nil {
		return bootstrapFailure(ctx, "count environments", err)
	}
	if environments > 1 || environments != 0 && !environmentMarked {
		return ErrBootstrapConflict
	}
	return nil
}

func (b *Bootstrapper) bootstrapID(ctx context.Context, key string) (uuid.UUID, bool, error) {
	marker, err := b.state.LoadState(ctx, key)
	if errors.Is(err, db.ErrSystemStateNotFound) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, bootstrapFailure(ctx, "read bootstrap marker", err)
	}
	id, err := uuid.Parse(string(marker))
	if err != nil || id == uuid.Nil || id.String() != string(marker) {
		return uuid.Nil, false, ErrBootstrapConflict
	}
	return id, true, nil
}

func (b *Bootstrapper) ensureBootstrapID(ctx context.Context, key string) (uuid.UUID, error) {
	id, exists, err := b.bootstrapID(ctx, key)
	if err != nil || exists {
		return id, err
	}
	id = uuid.New()
	if err := b.state.SaveState(ctx, key, []byte(id.String())); err != nil {
		return uuid.Nil, bootstrapFailure(ctx, "save bootstrap marker", err)
	}
	return id, nil
}

func (b *Bootstrapper) ensureBootstrapUser(ctx context.Context) (db.UserRecord, error) {
	id, err := b.ensureBootstrapID(ctx, bootstrapUserStateKey)
	if err != nil {
		return db.UserRecord{}, err
	}
	normalizedEmail := normalizeEmail(b.config.AdminEmail)
	user, err := b.users.UserByID(ctx, id)
	if errors.Is(err, db.ErrUserNotFound) {
		user, err = b.users.CreateUser(ctx, db.UserRecord{ID: id, Email: b.config.AdminEmail, NormalizedEmail: normalizedEmail, DisplayName: b.config.AdminDisplayName, Status: "disabled", MustChangePassword: true, IdentityProvider: "local", IdentityProviderKind: "local"})
	}
	if err != nil {
		return db.UserRecord{}, bootstrapFailure(ctx, "create administrator", err)
	}
	if (user.Status != "disabled" && user.Status != "active") || user.NormalizedEmail != normalizedEmail || user.IdentityProvider != "local" {
		return db.UserRecord{}, ErrBootstrapConflict
	}
	if err := b.passwords.Create(ctx, LocalIdentity{UserID: user.ID.String(), Email: user.Email}, b.password); err != nil {
		return db.UserRecord{}, bootstrapFailure(ctx, "create administrator identity", err)
	}
	if !user.MustChangePassword {
		if err := b.users.SetUserMustChangePassword(ctx, user.ID, true); err != nil {
			return db.UserRecord{}, bootstrapFailure(ctx, "set password requirement", err)
		}
	}
	active, err := activateUser(ctx, b.users, b.passwords, user)
	if err != nil {
		return db.UserRecord{}, bootstrapFailure(ctx, "activate administrator", err)
	}
	return active, nil
}

// validateCompletedState checks initialization history and surviving bootstrap
// credentials without re-provisioning identities or restoring authorization.
func (b *Bootstrapper) validateCompletedState(ctx context.Context) error {
	if err := b.validateCompletedServiceAccount(ctx); err != nil {
		return err
	}
	userID, marked, err := b.bootstrapID(ctx, bootstrapUserStateKey)
	switch {
	case errors.Is(err, ErrBootstrapConflict):
		return ErrBootstrapCompletion
	case err != nil:
		return err
	case marked:
		user, userErr := b.users.UserByID(ctx, userID)
		if errors.Is(userErr, db.ErrUserNotFound) {
			// The user may have been deleted after administration was transferred.
			// Keep the marker as history without recreating credentials or access.
			break
		}
		if userErr != nil {
			return bootstrapFailure(ctx, "validate administrator marker", userErr)
		}
		// A disabled bootstrap user is a valid completed state after an
		// administrator intentionally removes its login capability. Active
		// users, however, must still have the corresponding Dex identity; a
		// restored project database without its Dex row must fail closed rather
		// than reporting readiness with an unusable administrator.
		if user.Status == "active" {
			exists, existsErr := b.passwords.Exists(ctx, LocalIdentity{
				UserID: user.ID.String(),
				Email:  user.Email,
			})
			if existsErr != nil {
				return bootstrapFailure(ctx, "validate administrator identity", existsErr)
			}
			if !exists {
				return ErrBootstrapCompletion
			}
		}
	case b.config.AdminEmail != "":
		// Configured bootstrap always writes this marker before creating the
		// administrator, so a completed state without one is inconsistent.
		return ErrBootstrapCompletion
	}

	_, marked, err = b.bootstrapID(ctx, bootstrapEnvironmentStateKey)
	switch {
	case errors.Is(err, ErrBootstrapConflict):
		return ErrBootstrapCompletion
	case err != nil:
		return err
	case !marked:
		return ErrBootstrapCompletion
	}
	// Completion records how this installation was initialized. The original
	// environment may subsequently be deleted and administration transferred;
	// neither action makes bootstrap incomplete or authorizes re-granting access.
	return nil
}

func (b *Bootstrapper) markComplete(ctx context.Context) error {
	if err := b.state.SaveState(ctx, bootstrapCompletedStateKey, []byte("true")); err != nil {
		return bootstrapFailure(ctx, "save completion state", err)
	}
	return nil
}

func (b *Bootstrapper) ensureBootstrapEnvironment(ctx context.Context) (db.EnvironmentRecord, error) {
	id, err := b.ensureBootstrapID(ctx, bootstrapEnvironmentStateKey)
	if err != nil {
		return db.EnvironmentRecord{}, err
	}
	record, err := b.environments.EnvironmentByID(ctx, id)
	if err == nil {
		return record, nil
	}
	if !errors.Is(err, db.ErrEnvironmentNotFound) {
		return db.EnvironmentRecord{}, bootstrapFailure(ctx, "load default environment", err)
	}
	now := time.Now().UTC()
	return b.environments.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: b.config.EnvironmentName, CreatedAt: now, UpdatedAt: now})
}

func bootstrapFailure(ctx context.Context, detail string, causes ...error) error {
	classified := []error{fmt.Errorf("%w: %s", ErrBootstrapFailed, detail)}
	for _, cause := range causes {
		if safe := safeBootstrapCause(cause); safe != nil {
			classified = append(classified, safe)
		}
	}
	if safe := safeBootstrapCause(ctx.Err()); safe != nil {
		classified = append(classified, safe)
	}
	return errors.Join(classified...)
}

// safeBootstrapCause preserves only stable, non-sensitive error classes for
// startup classification. Dependency messages may contain SQL, URLs or
// credentials and must never escape this boundary.
func safeBootstrapCause(cause error) error {
	switch {
	case errors.Is(cause, context.Canceled):
		return context.Canceled
	case errors.Is(cause, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.Is(cause, ErrPasswordUnavailable):
		return ErrPasswordUnavailable
	case errors.Is(cause, db.ErrInvalidURL):
		return db.ErrInvalidURL
	case errors.Is(cause, db.ErrInvalidConfig):
		return db.ErrInvalidConfig
	case errors.Is(cause, db.ErrStartup):
		return db.ErrStartup
	case errors.Is(cause, db.ErrClosed):
		return db.ErrClosed
	case errors.Is(cause, db.ErrQuery):
		return db.ErrQuery
	case errors.Is(cause, db.ErrInvalidLock):
		return db.ErrInvalidLock
	case errors.Is(cause, ErrInvalidIdentity):
		return ErrInvalidIdentity
	case errors.Is(cause, ErrInvalidPassword):
		return ErrInvalidPassword
	case errors.Is(cause, ErrIdentityExists):
		return ErrIdentityExists
	case errors.Is(cause, ErrIdentityConflict):
		return ErrIdentityConflict
	default:
		return nil
	}
}
