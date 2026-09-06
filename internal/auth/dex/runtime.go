package dex

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"

	dexserver "github.com/dexidp/dex/server"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db/migrations"
)

// StartupLocker serializes stateful issuer initialization across replicas.
// db.Pool implements this interface with the shared PostgreSQL advisory lock.
type StartupLocker interface {
	WithAdvisoryLock(context.Context, int64, func(context.Context) error) error
}

// Runtime owns the embedded Dex server and its internal OIDC client. Dex types
// are kept behind this package boundary.
type Runtime struct {
	storage *Storage
	locker  StartupLocker

	issuerURL   string
	logger      *slog.Logger
	backchannel *http.Client

	startMu         sync.Mutex
	mu              sync.RWMutex
	server          *dexserver.Server
	serverCancel    context.CancelFunc
	clientSecret    []byte
	providers       config.IdentityProvidersConfig
	sessionConfig   config.SessionConfig
	browserSessions *browserSessionAuthority
}

// NewRuntime validates issuer settings without opening storage. Start performs
// all durable initialization under the shared startup lock.
func NewRuntime(storage *Storage, locker StartupLocker, publicURL string, logger *slog.Logger, providers config.IdentityProvidersConfig, sessionConfig config.SessionConfig) (*Runtime, error) {
	issuerURL, err := issuerURLFor(publicURL)
	if err != nil {
		return nil, err
	}
	if storage == nil || locker == nil {
		return nil, ErrIssuerUnavailable
	}
	if sessionConfig.IdleTimeout <= 0 || sessionConfig.AbsoluteTimeout < sessionConfig.IdleTimeout {
		return nil, ErrIssuerUnavailable
	}
	if err := providers.Validate(); err != nil {
		return nil, ErrProviderConfiguration
	}
	if logger == nil {
		logger = slog.Default()
	}
	runtime := &Runtime{
		storage:       storage,
		locker:        locker,
		issuerURL:     issuerURL,
		logger:        identityLogger(logger),
		providers:     providers,
		sessionConfig: sessionConfig,
	}
	runtime.backchannel, err = newBackchannelClient(issuerURL, runtime.Handler)
	if err != nil {
		return nil, err
	}
	return runtime, nil
}

// Start initializes the embedded issuer and its storage under one lifecycle lock.
func (i *Runtime) Start(ctx context.Context) error {
	if i == nil {
		return ErrIssuerUnavailable
	}
	i.startMu.Lock()
	defer i.startMu.Unlock()
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrIssuerStartup, err)
	}
	if i.ready() {
		return nil
	}
	startupContext, cancel := context.WithTimeout(ctx, i.storage.startupTimeout)
	defer cancel()
	err := i.locker.WithAdvisoryLock(startupContext, migrations.AdvisoryLockKey, func(lockContext context.Context) error {
		if err := i.storage.start(lockContext); err != nil {
			return err
		}
		return i.startIssuer(lockContext, ctx)
	})
	if err != nil {
		_ = i.storage.close()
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
	i.mu.Lock()
	serverCancel := i.serverCancel
	server := i.server
	i.server = nil
	i.serverCancel = nil
	i.browserSessions = nil
	clear(i.clientSecret)
	i.clientSecret = nil
	i.mu.Unlock()
	if serverCancel != nil {
		serverCancel()
	}
	if server != nil {
		for _, provider := range i.providers.Providers {
			if cached, found := server.Connectors().Cached(provider.ID); found {
				if closer, ok := cached.Connector.(io.Closer); ok {
					_ = closer.Close()
				}
			}
		}
	}
	return i.storage.close()
}

func (i *Runtime) ready() bool {
	if i == nil {
		return false
	}
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.server != nil && len(i.clientSecret) > 0
}

// Ready reports the shared authentication lifecycle's current state.
func (i *Runtime) Ready(context.Context) (bool, error) {
	if i == nil {
		return false, ErrIssuerUnavailable
	}
	return i.ready(), nil
}
