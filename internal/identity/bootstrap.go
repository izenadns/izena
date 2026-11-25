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
	"github.com/izenadns/izena/internal/locking"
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

type bootstrapStore interface {
	Users
	locking.Locker
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	CreateEnvironment(context.Context, db.EnvironmentRecord) (db.EnvironmentRecord, error)
	LoadStates(context.Context, ...string) (map[string][]byte, error)
	SaveState(context.Context, string, []byte) error
	BootstrapConflicts(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (bool, bool, error)
	CreateGlobalServiceAccount(context.Context, db.ServiceAccountRecord) (db.ServiceAccountRecord, error)
	GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error)
	CreateAPIToken(context.Context, db.APITokenRecord) error
	APITokenByID(context.Context, uuid.UUID) (db.APITokenRecord, error)
}

type bootstrapAuthority interface {
	Create(context.Context, LocalIdentity, []byte) error
	Exists(context.Context, LocalIdentity) (bool, error)
	EnsureMachineCredential(context.Context, uuid.UUID, []byte) error
	MachineCredentialExists(context.Context, uuid.UUID) (bool, error)
}

type RelationshipProvisioner interface {
	GrantInitialAccess(context.Context, uuid.UUID, []authz.Principal) error
}

// Bootstrapper creates the first system administrator, default environment and
// OpenFGA ownership relationships. All state changes are idempotent under the
// shared startup lock so a failed attempt can be retried on the next start.
type Bootstrapper struct {
	store          bootstrapStore
	authority      bootstrapAuthority
	relationships  RelationshipProvisioner
	config         config.BootstrapConfig
	password       []byte
	machineSecret  []byte
	providers      []Provider
	startupTimeout time.Duration
	mu             sync.Mutex
}

// NewBootstrapper bounds provisioning and the shared lock by startupTimeout.
func NewBootstrapper(store bootstrapStore, authority bootstrapAuthority, relationships RelationshipProvisioner, bootstrapConfig config.BootstrapConfig, password, machineSecret []byte, startupTimeout time.Duration, providers []Provider) (*Bootstrapper, error) {
	if store == nil || authority == nil || relationships == nil {
		return nil, ErrBootstrapFailed
	}
	if bootstrapConfig.AdminEmail == "" && len(password) != 0 || bootstrapConfig.ServiceAccountName == "" && len(machineSecret) != 0 {
		return nil, ErrBootstrapConflict
	}
	return &Bootstrapper{
		store:          store,
		authority:      authority,
		relationships:  relationships,
		config:         bootstrapConfig,
		password:       slices.Clone(password),
		machineSecret:  slices.Clone(machineSecret),
		providers:      slices.Clone(providers),
		startupTimeout: startupTimeout,
	}, nil
}

func (b *Bootstrapper) Start(ctx context.Context) error {
	if b == nil {
		return ErrBootstrapFailed
	}
	startupCtx, cancel := context.WithTimeout(ctx, b.startupTimeout)
	defer cancel()
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := startupCtx.Err(); err != nil {
		return errors.Join(ErrBootstrapFailed, err)
	}
	err := b.store.Lock(startupCtx, b.runLocked)
	if err == nil {
		err = startupCtx.Err()
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(ErrBootstrapFailed, err)
	}
	if err == nil {
		b.clearSecrets()
	}
	return err
}

func (b *Bootstrapper) Close(context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.clearSecrets()
	b.mu.Unlock()
	return nil
}

func (b *Bootstrapper) clearSecrets() {
	clear(b.password)
	clear(b.machineSecret)
	b.password, b.machineSecret = nil, nil
}

func (b *Bootstrapper) runLocked(ctx context.Context) error {
	markers, err := b.store.LoadStates(ctx, bootstrapCompletedStateKey, bootstrapUserStateKey, bootstrapServiceAccountStateKey, bootstrapEnvironmentStateKey)
	if err != nil {
		return bootstrapFailure(ctx, "read bootstrap state", err)
	}
	state, completed := markers[bootstrapCompletedStateKey]
	if completed && string(state) != "true" {
		return ErrBootstrapCompletion
	}
	if !completed {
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
	}
	var userID, accountID, environmentID uuid.UUID
	for key, id := range map[string]*uuid.UUID{
		bootstrapUserStateKey: &userID, bootstrapServiceAccountStateKey: &accountID, bootstrapEnvironmentStateKey: &environmentID,
	} {
		marker, exists := markers[key]
		if !exists {
			continue
		}
		value := string(marker)
		parsed, err := uuid.Parse(value)
		if err != nil || parsed == uuid.Nil || parsed.String() != value {
			if completed {
				return ErrBootstrapCompletion
			}
			return ErrBootstrapConflict
		}
		*id = parsed
	}
	if completed {
		return b.validateCompletedState(ctx, userID, accountID, environmentID)
	}
	if err := b.validateInitialState(ctx, userID, accountID, environmentID); err != nil {
		return err
	}
	principals := make([]authz.Principal, 0, 2)
	if b.config.AdminEmail != "" {
		if len(b.password) == 0 {
			return ErrBootstrapRequired
		}
		user, err := b.ensureBootstrapUser(ctx, userID)
		if err != nil {
			return err
		}
		principals = append(principals, authz.User(user.ID))
	}
	if b.config.ServiceAccountName != "" {
		if len(b.machineSecret) == 0 {
			return ErrBootstrapRequired
		}
		account, err := b.ensureBootstrapServiceAccount(ctx, accountID)
		if err != nil {
			return err
		}
		principals = append(principals, authz.ServiceAccount(account.ID))
	}
	createdEnvironment, err := b.ensureBootstrapEnvironment(ctx, environmentID)
	if err != nil {
		return bootstrapFailure(ctx, "create default environment", err)
	}
	if err := b.relationships.GrantInitialAccess(ctx, createdEnvironment.ID, principals); err != nil {
		return bootstrapFailure(ctx, "grant initial access", err)
	}
	if err := b.store.SaveState(ctx, bootstrapCompletedStateKey, []byte("true")); err != nil {
		return bootstrapFailure(ctx, "save completion state", err)
	}
	return nil
}

func (b *Bootstrapper) validateInitialState(ctx context.Context, userID, accountID, environmentID uuid.UUID) error {
	otherIdentities, otherEnvironments, err := b.store.BootstrapConflicts(ctx, userID, accountID, environmentID)
	if err != nil {
		return bootstrapFailure(ctx, "check existing bootstrap data", err)
	}
	if otherIdentities {
		return ErrBootstrapConflict
	}
	if b.config.AdminEmail == "" && b.config.ServiceAccountName == "" {
		if userID == uuid.Nil && accountID == uuid.Nil && environmentID == uuid.Nil {
			return ErrBootstrapRequired
		}
		return ErrBootstrapConflict
	}
	if otherEnvironments || userID != uuid.Nil && b.config.AdminEmail == "" || accountID != uuid.Nil && b.config.ServiceAccountName == "" {
		return ErrBootstrapConflict
	}
	return nil
}

func (b *Bootstrapper) ensureBootstrapID(ctx context.Context, key string, id uuid.UUID) (uuid.UUID, error) {
	if id != uuid.Nil {
		return id, nil
	}
	id = uuid.New()
	if err := b.store.SaveState(ctx, key, []byte(id.String())); err != nil {
		return uuid.Nil, bootstrapFailure(ctx, "save bootstrap marker", err)
	}
	return id, nil
}

func (b *Bootstrapper) ensureBootstrapUser(ctx context.Context, id uuid.UUID) (db.UserRecord, error) {
	id, err := b.ensureBootstrapID(ctx, bootstrapUserStateKey, id)
	if err != nil {
		return db.UserRecord{}, err
	}
	normalizedEmail := normalizeEmail(b.config.AdminEmail)
	user, err := b.store.UserByID(ctx, id)
	if errors.Is(err, db.ErrUserNotFound) {
		user, err = b.store.CreateUser(ctx, db.UserRecord{ID: id, Email: b.config.AdminEmail, NormalizedEmail: normalizedEmail, DisplayName: b.config.AdminDisplayName, Status: "disabled", MustChangePassword: true, IdentityProvider: "local", IdentityProviderKind: "local"})
	}
	if err != nil {
		return db.UserRecord{}, bootstrapFailure(ctx, "create administrator", err)
	}
	// The temporary password can be changed only after bootstrap completes.
	if !user.MustChangePassword || (user.Status != "disabled" && user.Status != "active") || user.NormalizedEmail != normalizedEmail || user.IdentityProvider != "local" {
		return db.UserRecord{}, ErrBootstrapConflict
	}
	if err := b.authority.Create(ctx, LocalIdentity{UserID: user.ID, Email: user.Email}, b.password); err != nil {
		return db.UserRecord{}, bootstrapFailure(ctx, "create administrator identity", err)
	}
	// Bootstrap finishes before the account can be disabled through the API.
	active, err := b.store.SetUserStatus(ctx, user.ID, "active", nil)
	if err != nil {
		return db.UserRecord{}, bootstrapFailure(ctx, "activate administrator", err)
	}
	return active, nil
}

// validateCompletedState checks initialization history and surviving bootstrap
// credentials without re-provisioning identities or restoring authorization.
func (b *Bootstrapper) validateCompletedState(ctx context.Context, userID, accountID, environmentID uuid.UUID) error {
	if err := b.validateCompletedServiceAccount(ctx, accountID); err != nil {
		return err
	}
	if userID != uuid.Nil {
		user, err := b.store.UserByID(ctx, userID)
		if err != nil && !errors.Is(err, db.ErrUserNotFound) {
			return bootstrapFailure(ctx, "validate administrator marker", err)
		}
		// The original administrator may have been disabled or deleted after a transfer.
		if err == nil && user.Status == "active" {
			exists, err := b.authority.Exists(ctx, LocalIdentity{UserID: user.ID, Email: user.Email})
			if err != nil {
				return bootstrapFailure(ctx, "validate administrator identity", err)
			}
			if !exists {
				return ErrBootstrapCompletion
			}
		}
	} else if b.config.AdminEmail != "" {
		return ErrBootstrapCompletion
	}
	if environmentID == uuid.Nil {
		return ErrBootstrapCompletion
	}
	return nil
}

func (b *Bootstrapper) ensureBootstrapEnvironment(ctx context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	id, err := b.ensureBootstrapID(ctx, bootstrapEnvironmentStateKey, id)
	if err != nil {
		return db.EnvironmentRecord{}, err
	}
	record, err := b.store.EnvironmentByID(ctx, id)
	if err == nil {
		return record, nil
	}
	if !errors.Is(err, db.ErrEnvironmentNotFound) {
		return db.EnvironmentRecord{}, bootstrapFailure(ctx, "load default environment", err)
	}
	now := time.Now().UTC()
	return b.store.CreateEnvironment(ctx, db.EnvironmentRecord{ID: id, Name: b.config.EnvironmentName, CreatedAt: now, UpdatedAt: now})
}

func bootstrapFailure(ctx context.Context, detail string, cause error) error {
	return errors.Join(fmt.Errorf("%w: %s", ErrBootstrapFailed, detail), safeBootstrapCause(cause), safeBootstrapCause(ctx.Err()))
}

// safeBootstrapCause preserves only stable, non-sensitive error classes for
// startup classification. Dependency messages may contain SQL, URLs or
// credentials and must never escape this boundary.
func safeBootstrapCause(cause error) error {
	for _, kind := range []error{
		context.Canceled, context.DeadlineExceeded, ErrPasswordUnavailable,
		db.ErrInvalidURL, db.ErrInvalidConfig, db.ErrStartup, db.ErrClosed, db.ErrQuery, db.ErrInvalidLock,
		ErrInvalidIdentity, ErrInvalidPassword, ErrIdentityExists, ErrIdentityConflict,
	} {
		if errors.Is(cause, kind) {
			return kind
		}
	}
	return nil
}
