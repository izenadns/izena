package dex

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	dexapi "github.com/dexidp/dex/api/v2"
	dexserver "github.com/dexidp/dex/server"
	dexsession "github.com/dexidp/dex/server/session"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
	"golang.org/x/oauth2"
)

// Runtime owns the embedded Dex server and its internal OIDC client. Dex types
// are kept behind this package boundary.
type Runtime struct {
	openStorage    storageOpener
	startupTimeout time.Duration
	application    applicationStore

	issuerURL           string
	logger              *slog.Logger
	browserClientSecret string
	browserCookieKey    []byte

	startMu       sync.Mutex
	active        atomic.Pointer[runningIssuer]
	providers     config.IdentityProvidersConfig
	sessionConfig config.SessionConfig
}

type runningIssuer struct {
	store              dexstorage.Storage
	server             *dexserver.Server
	clients            dexapi.DexServer
	stop               context.CancelFunc
	oidcConfig         oauth2.Config
	idTokenVerifier    *oidc.IDTokenVerifier
	passwordConnectors []string
	sessionManager     *dexsession.Manager
}

type applicationStore interface {
	locking.Locker
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
	CleanupAuthenticationMetadata(context.Context, time.Time) error
}

// NewRuntime takes the issuer origin and provider settings from config.Load.
// Start performs durable initialization under the shared startup lock.
func NewRuntime(databaseURL string, startupTimeout time.Duration, store applicationStore, issuerURL string, masterKey secrets.MasterKey, providers config.IdentityProvidersConfig, sessionConfig config.SessionConfig) (*Runtime, error) {
	logger := identityLogger(slog.Default())
	open, err := storageFor(databaseURL, startupTimeout, logger)
	if err != nil {
		return nil, err
	}
	if store == nil || sessionConfig.IdleTimeout <= 0 || sessionConfig.AbsoluteTimeout < sessionConfig.IdleTimeout {
		return nil, ErrIssuerUnavailable
	}
	clientSecret, clientErr := masterKey.KeyedDigest("dex-browser-client", []byte(issuerURL))
	cookieKey, cookieErr := masterKey.KeyedDigest("dex-browser-cookie", []byte(issuerURL))
	defer clear(clientSecret)
	if clientErr != nil || cookieErr != nil {
		return nil, ErrIssuerUnavailable
	}
	return &Runtime{
		openStorage:         open,
		startupTimeout:      startupTimeout,
		application:         store,
		issuerURL:           issuerURL,
		logger:              logger,
		browserClientSecret: base64.RawURLEncoding.EncodeToString(clientSecret),
		browserCookieKey:    cookieKey,
		providers:           providers,
		sessionConfig:       sessionConfig,
	}, nil
}

// Start initializes the embedded issuer and its storage under one lifecycle lock.
func (i *Runtime) Start(ctx context.Context) error {
	if i == nil || i.openStorage == nil {
		return ErrIssuerUnavailable
	}
	i.startMu.Lock()
	defer i.startMu.Unlock()
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrIssuerStartup, err)
	}
	if i.active.Load() != nil {
		return nil
	}
	startupContext, cancel := context.WithTimeout(ctx, i.startupTimeout)
	defer cancel()
	err := i.application.Lock(startupContext, func(lockContext context.Context) error {
		if err := lockContext.Err(); err != nil {
			return dexLifecycleError(ErrStorageStartup, err)
		}
		store, err := i.openStorage(lockContext)
		if err != nil {
			return dexLifecycleError(ErrStorageStartup, err)
		}
		store = &authenticationGC{Storage: store, cleanup: i.application.CleanupAuthenticationMetadata}
		serverContext, stop := context.WithCancel(ctx)
		issuer := &runningIssuer{store: store, stop: stop}
		err = i.startIssuer(lockContext, serverContext, issuer)
		// Native storage can finish a call after the startup context expires.
		if err := errors.Join(err, lockContext.Err()); err != nil {
			_ = i.closeIssuer(issuer)
			return err
		}
		i.active.Store(issuer)
		return nil
	})
	if err != nil {
		return errors.Join(ErrIssuerStartup, err)
	}
	return nil
}

// Close stops issuer background work and each configured connector. The
// application has already drained requests before invoking this boundary.
func (i *Runtime) Close(context.Context) error {
	if i == nil {
		return nil
	}
	i.startMu.Lock()
	defer i.startMu.Unlock()
	return i.closeIssuer(i.active.Swap(nil))
}

func (i *Runtime) closeIssuer(current *runningIssuer) error {
	if current == nil {
		return nil
	}
	current.stop()
	if current.server != nil {
		for _, provider := range []string{"oidc", "ldap"} {
			cached, _ := current.server.Connectors().Cached(provider)
			if closer, ok := cached.Connector.(io.Closer); ok {
				_ = closer.Close()
			}
		}
	}
	return dexLifecycleError(ErrStorageClosed, current.store.Close())
}

// Format excludes the native store, client secret, and provider configuration.
func (*Runtime) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "embedded Dex runtime")
}

func (i *Runtime) currentIssuer() *runningIssuer {
	if i == nil {
		return nil
	}
	return i.active.Load()
}
