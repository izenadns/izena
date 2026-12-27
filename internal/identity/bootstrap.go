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
	bootstrapUserStateKey           = "bootstrap_user_id"
	bootstrapEmailStateKey          = "bootstrap_user_email"
	bootstrapServiceAccountStateKey = "bootstrap_service_account_id"
	bootstrapServiceAccountNameKey  = "bootstrap_service_account_name"
	bootstrapEnvironmentStateKey    = "bootstrap_environment_id"
	bootstrapEnvironmentNameKey     = "bootstrap_environment_name"
	bootstrapCompletedStateKey      = "bootstrap_completed"
)

var (
	ErrBootstrapRequired   = errors.New("initial setup requires matching bootstrap credentials")
	ErrBootstrapConflict   = errors.New("initial setup conflicts with existing state")
	ErrBootstrapCompletion = errors.New("initial administrator completion state is inconsistent")
	ErrBootstrapFailed     = errors.New("initial administrator bootstrap failed")
)

type bootstrapStore interface {
	Users
	locking.Locker
	InTransaction(context.Context, func(context.Context) error) error
	LoadStates(context.Context, ...string) (map[string][]byte, error)
	SaveState(context.Context, string, []byte) error
	HasBootstrapData(context.Context) (bool, error)
	CreateEnvironment(context.Context, db.EnvironmentRecord) (db.EnvironmentRecord, error)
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

// Bootstrapper publishes the initial identities only after the native writes
// succeed. Retries reuse the reserved IDs and never regrant a completed setup.
type Bootstrapper struct {
	store          bootstrapStore
	authority      bootstrapAuthority
	relationships  RelationshipProvisioner
	config         config.BootstrapConfig
	password       []byte
	machineSecret  []byte
	startupTimeout time.Duration
	providers      []string
	mu             sync.Mutex
}

func NewBootstrapper(store bootstrapStore, authority bootstrapAuthority, relationships RelationshipProvisioner, bootstrapConfig config.BootstrapConfig, password, machineSecret []byte, startupTimeout time.Duration, providers []string) (*Bootstrapper, error) {
	if store == nil || authority == nil || relationships == nil || startupTimeout <= 0 {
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

type bootstrapState struct {
	user            db.UserRecord
	accountID       uuid.UUID
	accountName     string
	environmentID   uuid.UUID
	environmentName string
}

func (b *Bootstrapper) runLocked(ctx context.Context) error {
	markers, err := b.store.LoadStates(ctx, bootstrapUserStateKey, bootstrapEmailStateKey, bootstrapServiceAccountStateKey, bootstrapServiceAccountNameKey,
		bootstrapEnvironmentStateKey, bootstrapEnvironmentNameKey, bootstrapCompletedStateKey)
	if err != nil {
		return bootstrapFailure(ctx, "read bootstrap state", err)
	}
	var state bootstrapState
	if len(markers) > 0 {
		var complete bool
		state, complete, err = readBootstrapState(markers)
		if err != nil {
			return err
		}
		if complete {
			return b.validateCompletedState(ctx, state)
		}
	}
	exists, err := b.store.HasBootstrapData(ctx)
	if err != nil {
		return bootstrapFailure(ctx, "check existing bootstrap data", err)
	}
	if exists {
		return ErrBootstrapConflict
	}
	email, name, err := b.initialOwners(ctx)
	if err != nil {
		return err
	}
	if b.config.EnvironmentName == "" {
		return ErrBootstrapRequired
	}
	if len(markers) == 0 {
		state, err = b.reserve(ctx, email, name)
		if err != nil {
			return bootstrapFailure(ctx, "reserve initial identities", err)
		}
	} else if state.user.NormalizedEmail != email || state.accountName != name || state.environmentName != b.config.EnvironmentName {
		return ErrBootstrapRequired
	}
	principals := make([]authz.Principal, 0, 2)
	if state.user.ID != uuid.Nil {
		state.user.Email = b.config.AdminEmail
		state.user.DisplayName = b.config.AdminDisplayName
		state.user.Status = "active"
		state.user.IdentityProvider = "local"
		state.user.MustChangePassword = true
		if err := b.authority.Create(ctx, LocalIdentity{UserID: state.user.ID, Email: state.user.Email}, b.password); err != nil {
			return bootstrapFailure(ctx, "create administrator identity", err)
		}
		principals = append(principals, authz.User(state.user.ID))
	}
	if state.accountID != uuid.Nil {
		if err := b.authority.EnsureMachineCredential(ctx, bootstrapMachineTokenID(), b.machineSecret); err != nil {
			return bootstrapFailure(ctx, "create service-account credential", err)
		}
		principals = append(principals, authz.ServiceAccount(state.accountID))
	}
	if err := b.relationships.GrantInitialAccess(ctx, state.environmentID, principals); err != nil {
		return bootstrapFailure(ctx, "grant initial access", err)
	}
	err = b.store.InTransaction(ctx, func(ctx context.Context) error {
		if state.user.ID != uuid.Nil {
			if _, err := b.store.CreateUser(ctx, state.user); err != nil {
				return err
			}
		}
		if state.accountID != uuid.Nil {
			if err := b.publishServiceAccount(ctx, state); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		if _, err := b.store.CreateEnvironment(ctx, db.EnvironmentRecord{
			ID: state.environmentID, Name: state.environmentName, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		return b.store.SaveState(ctx, bootstrapCompletedStateKey, []byte("true"))
	})
	if err != nil {
		return bootstrapFailure(ctx, "publish initial identities", err)
	}
	return nil
}

// Validate the full set before reserving any IDs or contacting native stores.
func (b *Bootstrapper) initialOwners(ctx context.Context) (string, string, error) {
	email, name := b.config.AdminEmail, b.config.ServiceAccountName
	if name == "" && (email == "" || !slices.Contains(b.providers, "local")) {
		return "", "", ErrBootstrapRequired
	}
	if email != "" && len(b.password) == 0 || name != "" && len(b.machineSecret) == 0 {
		return "", "", ErrBootstrapRequired
	}
	var err error
	if email != "" {
		email, err = validateUserFields(email, b.config.AdminDisplayName)
		if err != nil {
			return "", "", bootstrapFailure(ctx, "validate administrator metadata", err)
		}
	}
	if name != "" {
		name, err = serviceaccount.NormalizeName(name)
		if err != nil {
			return "", "", bootstrapFailure(ctx, "validate service-account name", err)
		}
	}
	return email, name, nil
}

// Reserve all IDs and names together before contacting native stores.
func (b *Bootstrapper) reserve(ctx context.Context, email, name string) (bootstrapState, error) {
	var state bootstrapState
	state.user.NormalizedEmail, state.accountName = email, name
	state.environmentName = b.config.EnvironmentName
	err := b.store.InTransaction(ctx, func(ctx context.Context) error {
		for _, owner := range []struct {
			id                 *uuid.UUID
			key, nameKey, name string
		}{
			{&state.user.ID, bootstrapUserStateKey, bootstrapEmailStateKey, email},
			{&state.accountID, bootstrapServiceAccountStateKey, bootstrapServiceAccountNameKey, name},
			{&state.environmentID, bootstrapEnvironmentStateKey, bootstrapEnvironmentNameKey, state.environmentName},
		} {
			if owner.name == "" {
				continue
			}
			*owner.id = uuid.New()
			if err := b.store.SaveState(ctx, owner.key, []byte(owner.id.String())); err != nil {
				return err
			}
			if err := b.store.SaveState(ctx, owner.nameKey, []byte(owner.name)); err != nil {
				return err
			}
		}
		return nil
	})
	return state, err
}

func readBootstrapState(markers map[string][]byte) (bootstrapState, bool, error) {
	value, complete := markers[bootstrapCompletedStateKey]
	inconsistent := ErrBootstrapConflict
	if complete {
		inconsistent = ErrBootstrapCompletion
	}
	readOwner := func(idKey, nameKey string) (uuid.UUID, string, error) {
		raw, hasID := markers[idKey]
		name, hasName := markers[nameKey]
		if !hasID && !hasName {
			return uuid.Nil, "", nil
		}
		id, err := uuid.ParseBytes(raw)
		if err != nil || id == uuid.Nil || id.String() != string(raw) || len(name) == 0 {
			return uuid.Nil, "", inconsistent
		}
		return id, string(name), nil
	}
	userID, email, err := readOwner(bootstrapUserStateKey, bootstrapEmailStateKey)
	if err != nil {
		return bootstrapState{}, false, err
	}
	accountID, name, err := readOwner(bootstrapServiceAccountStateKey, bootstrapServiceAccountNameKey)
	if err != nil {
		return bootstrapState{}, false, err
	}
	environmentID, environmentName, err := readOwner(bootstrapEnvironmentStateKey, bootstrapEnvironmentNameKey)
	if err != nil || environmentID == uuid.Nil || userID == uuid.Nil && accountID == uuid.Nil || complete && string(value) != "true" {
		return bootstrapState{}, false, inconsistent
	}
	return bootstrapState{user: db.UserRecord{ID: userID, NormalizedEmail: email}, accountID: accountID, accountName: name,
		environmentID: environmentID, environmentName: environmentName}, complete, nil
}

// Never replay credentials or restore a revoked grant on restart.
func (b *Bootstrapper) validateCompletedState(ctx context.Context, state bootstrapState) error {
	if err := b.validateCompletedServiceAccount(ctx, state.accountID); err != nil {
		return err
	}
	if state.user.ID == uuid.Nil {
		if b.config.AdminEmail != "" {
			return ErrBootstrapCompletion
		}
		return nil
	}
	saved, err := b.store.UserByID(ctx, state.user.ID)
	// Administration can be transferred before disabling or deleting the initial user.
	if errors.Is(err, db.ErrUserNotFound) {
		return nil
	}
	if err != nil {
		return bootstrapFailure(ctx, "load administrator identity", err)
	}
	if saved.IdentityProvider != "local" || saved.NormalizedEmail != state.user.NormalizedEmail {
		return ErrBootstrapCompletion
	}
	if saved.Status != "active" {
		return nil
	}
	exists, err := b.authority.Exists(ctx, LocalIdentity{UserID: saved.ID, Email: saved.Email})
	if err != nil {
		return bootstrapFailure(ctx, "validate administrator identity", err)
	}
	if !exists {
		return ErrBootstrapCompletion
	}
	return nil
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
		ErrInvalidIdentity, ErrInvalidPassword, ErrIdentityExists, ErrIdentityConflict, authz.ErrUnavailable, authz.ErrAuthorizationStore,
	} {
		if errors.Is(cause, kind) {
			return kind
		}
	}
	return nil
}
