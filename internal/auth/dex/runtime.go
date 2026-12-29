// Package dex embeds Izena's local OIDC issuer and its OAuth clients.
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
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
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
	openStorage      storageOpener
	synchronousClose bool
	startupTimeout   time.Duration
	application      applicationStore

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
	providers          []string
	passwordConnectors []string
	application        applicationStore
	store              storage.Storage
	server             *dexserver.Server
	discovery          []byte
	stop               context.CancelFunc
	keys               signer.Signer
	probe              chan struct{}
	sessionReads       chan struct{}
	sessions           dexsession.Manager
	client             oauth2.Config
	clients            dexapi.DexServer
	verifier           *oidc.IDTokenVerifier
}

type applicationStore interface {
	locking.Locker
	LockSessionActivity(context.Context, string, func() error) error
	UserByID(context.Context, uuid.UUID) (db.UserRecord, error)
}

// NewRuntime takes the issuer origin and provider settings from config.Load.
// Start performs durable initialization under the shared startup lock.
func NewRuntime(databaseURL string, startupTimeout time.Duration, store applicationStore, issuerURL string, masterKey secrets.MasterKey, providers config.IdentityProvidersConfig, sessionConfig config.SessionConfig) (*Runtime, error) {
	logger := identityLogger(slog.Default())
	open, synchronousClose, err := storageFor(databaseURL, startupTimeout, logger)
	if err != nil {
		return nil, err
	}
	if store == nil || startupTimeout <= 0 || sessionConfig.IdleTimeout <= 0 || sessionConfig.AbsoluteTimeout < sessionConfig.IdleTimeout || sessionConfig.LoginStateTimeout <= 0 {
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
		synchronousClose:    synchronousClose,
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
		serverContext, stop := context.WithCancel(ctx)
		issuer := &runningIssuer{
			application: i.application, store: store, stop: stop, probe: make(chan struct{}, 1),
			// Leave room for signing key probes and issuer requests.
			sessionReads: make(chan struct{}, maxOpenConns-1),
		}
		err = i.startIssuer(lockContext, serverContext, issuer)
		// Native storage can finish a call after the startup context expires.
		if err := errors.Join(err, lockContext.Err()); err != nil {
			_ = issuer.close()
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
func (i *Runtime) Close(ctx context.Context) error {
	if i == nil {
		return nil
	}
	i.startMu.Lock()
	defer i.startMu.Unlock()
	current := i.active.Swap(nil)
	if current == nil {
		return nil
	}
	if i.synchronousClose {
		return current.close()
	}
	// The native SQL store waits on borrowers without inspecting a context.
	done := make(chan error, 1)
	go func() { done <- current.close() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Dex uses a contextless SQL query to read signing keys. Allow only one
// in flight and let probes time out without waiting on the native driver.
func (i *Runtime) Ready(ctx context.Context) bool {
	r := i.currentIssuer()
	if r == nil {
		return false
	}
	select {
	case r.probe <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	result := make(chan bool, 1)
	go func() {
		defer func() { <-r.probe }()
		result <- r.hasKeys(ctx)
	}()
	select {
	case ok := <-result:
		return ok && ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (r *runningIssuer) hasKeys(ctx context.Context) bool {
	// The probe slot and cancellation can become ready together. Check
	// again before starting a lookup that cannot be interrupted.
	if ctx.Err() != nil {
		return false
	}
	keys, err := r.keys.ValidationKeys(ctx)
	return err == nil && ctx.Err() == nil && len(keys) > 0
}

func (r *runningIssuer) close() error {
	r.stop()
	if r.server != nil {
		for _, provider := range []string{"oidc", "ldap"} {
			cached, _ := r.server.Connectors().Cached(provider)
			if closer, ok := cached.Connector.(io.Closer); ok {
				_ = closer.Close()
			}
		}
	}
	return dexLifecycleError(ErrStorageClosed, r.store.Close())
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
