package main

import (
	"context"
	"errors"
	"log/slog"

	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/admission"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/pdns"
	"github.com/izenadns/izena/internal/server"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type identityProviderRegistrar struct {
	pool      *db.Pool
	providers []db.IdentityProviderConnector
}

func (r identityProviderRegistrar) Start(ctx context.Context) error {
	return r.pool.RegisterIdentityProviderConnectors(ctx, r.providers)
}

func (identityProviderRegistrar) Close(context.Context) error { return nil }

func newDependencies(cfg *config.Config, ctx context.Context, metrics *observability.Metrics, tracing *observability.Tracing) (app.Dependencies, error) {
	logger := slog.Default()
	pool, err := db.NewPool(cfg.DatabaseURL(), cfg.Database)
	if err != nil {
		return app.Dependencies{}, err
	}
	if tracing != nil {
		pool.SetTracer(tracing.Tracer())
	}
	if metrics != nil {
		metrics.SetDBPoolStats(func() observability.DBPoolStats {
			stats := pool.Stats()
			return observability.DBPoolStats{Acquired: float64(stats.Acquired), Idle: float64(stats.Idle)}
		})
	}
	projectMigrations := migrations.NewRunnerWithTimeout(pool, cfg.Database.StartupTimeout)
	masterKey, err := cfg.EncryptionMasterKey()
	if err != nil {
		return app.Dependencies{}, err
	}
	dexStorage, err := dex.NewStorage(cfg.DatabaseURL(), cfg.Database.StartupTimeout, logger)
	if err != nil {
		return app.Dependencies{}, err
	}
	authentication, err := dex.NewRuntime(dexStorage, pool, cfg.PublicURL, logger, cfg.IdentityProviders, cfg.Session)
	if err != nil {
		return app.Dependencies{}, err
	}
	providers := authentication.EnabledProviders()
	directory, err := identity.NewDirectory(pool, providers)
	if err != nil {
		return app.Dependencies{}, err
	}
	authorization, err := authz.NewRuntime(pool, cfg.DatabaseURL(), cfg.Database.StartupTimeout, directory)
	if err != nil {
		return app.Dependencies{}, err
	}

	providerConnectors := make([]db.IdentityProviderConnector, 0, len(cfg.IdentityProviders.Providers))
	for _, provider := range cfg.IdentityProviders.Providers {
		providerConnectors = append(providerConnectors, db.IdentityProviderConnector{ID: provider.ID, Kind: provider.Type})
	}

	return app.Dependencies{
		Tracing: tracing,
		Infrastructure: []app.Component{
			pool, projectMigrations, authorization,
			identityProviderRegistrar{pool: pool, providers: providerConnectors}, authentication,
		},
		BuildServices: func() (app.Services, error) {
			relationships, err := authorization.Adapter()
			if err != nil {
				return app.Services{}, err
			}
			passwords, err := dex.NewPasswordAdapter(dexStorage, cfg.Session.PasswordMinLength, cfg.Session.PasswordMaxLength)
			if err != nil {
				return app.Services{}, err
			}
			var authorizationObserver authz.AuthorizationObserver
			if metrics != nil {
				authorizationObserver = metrics
			}
			requestAuthorizer, err := authz.NewRequestAuthorizer(relationships, directory, pool.ActiveAPIToken, authorizationObserver)
			if err != nil {
				return app.Services{}, err
			}
			auditService, err := audit.NewService(pool, requestAuthorizer)
			if err != nil {
				return app.Services{}, err
			}
			upstreamClients, err := pdns.NewTransportPool(pdns.DefaultTransportPoolCapacity, pdns.DefaultMaxConcurrentRequests)
			if err != nil {
				return app.Services{}, err
			}
			pdnsClientFactory := server.ClientFactoryFunc(func(clientConfig pdns.Config) (server.Client, error) {
				clientConfig.Metrics = metrics
				if tracing != nil {
					clientConfig.Tracer = tracing.Tracer()
				}
				return upstreamClients.NewClient(clientConfig)
			})
			membershipLocker, err := locking.NewPostgresLocker(pool)
			if err != nil {
				return app.Services{}, err
			}
			oidcClient, err := authentication.OIDCClient()
			if err != nil {
				return app.Services{}, err
			}
			sessions, err := session.NewService(pool, pool, directory, masterKey, oidcClient, session.Config{
				AdmissionLocker: membershipLocker, Authority: authentication,
				LoginStateTimeout: cfg.Session.LoginStateTimeout, CookieName: effectiveSessionCookieName(cfg),
			})
			if err != nil {
				return app.Services{}, err
			}
			mutationLocker := browserMutationLocker{locker: membershipLocker, sessions: sessions}
			serverService, err := server.NewService(pool, requestAuthorizer, relationships, mutationLocker, masterKey, pdnsClientFactory, server.Options{
				ClientTimeout: cfg.PDNS.Timeout, ActionTimeout: cfg.PDNS.ActionTimeout,
				MaxIdleConns: cfg.PDNS.MaxIdleConns, MaxIdlePerHost: cfg.PDNS.MaxIdleConnsPerHost,
			})
			if err != nil {
				return app.Services{}, err
			}
			serverHealth, err := server.NewHealthMonitor(serverService, pool, server.DefaultHealthCheckInterval)
			if err != nil {
				return app.Services{}, err
			}
			groupService, err := group.NewService(pool, relationships, requestAuthorizer, mutationLocker)
			if err != nil {
				return app.Services{}, err
			}
			globalServiceAccountService, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, mutationLocker, relationships, authentication)
			if err != nil {
				return app.Services{}, err
			}
			globalTokenService, err := serviceaccount.NewGlobalTokenService(pool, pool, requestAuthorizer, mutationLocker, authentication, relationships)
			if err != nil {
				return app.Services{}, err
			}
			personalTokens, err := serviceaccount.NewPersonalTokenService(pool, pool, relationships, authentication, mutationLocker)
			if err != nil {
				return app.Services{}, err
			}
			accessService, err := access.NewService(requestAuthorizer, relationships, pool, mutationLocker, serverService)
			if err != nil {
				return app.Services{}, err
			}
			environmentService, err := environment.NewEnvironmentService(pool, requestAuthorizer, relationships, mutationLocker)
			if err != nil {
				return app.Services{}, err
			}
			credentialRevoker, err := identity.NewCredentialRevoker(pool, authentication)
			if err != nil {
				return app.Services{}, err
			}
			userService, err := identity.NewUserService(pool, passwords, requestAuthorizer, relationships, credentialRevoker, providers, mutationLocker)
			if err != nil {
				return app.Services{}, err
			}
			bearerAuthenticator, err := serviceaccount.NewBearerAuthenticator(pool, authentication)
			if err != nil {
				return app.Services{}, err
			}
			passwordChange, err := identity.NewPasswordChangeService(pool, passwords, membershipLocker)
			if err != nil {
				return app.Services{}, err
			}
			bootstrap, err := identity.NewBootstrapperWithTimeout(
				pool,
				pool,
				passwords,
				relationships,
				pool,
				pool,
				cfg.Bootstrap,
				cfg.BootstrapAdminPassword(),
				cfg.Database.StartupTimeout,
				identity.BootstrapServiceAccount{Store: pool, Authority: authentication, Secret: cfg.BootstrapServiceAccountSecret()},
				providers,
			)
			if err != nil {
				return app.Services{}, err
			}
			readiness := newDependencyReadiness(pool, authorization, authentication)
			sessionCleanup, err := session.NewCleanup(pool)
			if err != nil {
				return app.Services{}, err
			}
			zoneService, err := dns.NewService(serverService, dns.Options{ActionTimeout: cfg.PDNS.ActionTimeout, Audit: auditService.Writer(), Authorizer: requestAuthorizer, ZoneGrantCleaner: relationships, Locker: mutationLocker})
			if err != nil {
				return app.Services{}, err
			}
			authenticationAdmission, err := admission.NewLimiter(pool, masterKey)
			if err != nil {
				return app.Services{}, err
			}
			server := newHTTPServer(cfg, ctx, httpDependencies{
				Metrics:          metrics,
				Tracing:          tracing,
				Authentication:   authentication,
				Readiness:        readiness,
				Sessions:         sessions,
				PasswordChange:   passwordChange,
				Users:            userService,
				Environments:     environmentService,
				Servers:          serverService,
				Zones:            zoneService,
				Audits:           auditService,
				Groups:           groupService,
				GlobalAccounts:   globalServiceAccountService,
				GlobalTokens:     globalTokenService,
				PersonalTokens:   personalTokens,
				Access:           accessService,
				Authorizer:       requestAuthorizer,
				AdmissionLimiter: authenticationAdmission,
				PasswordPolicy:   passwordPolicyConfig{minLength: cfg.Session.PasswordMinLength, maxLength: cfg.Session.PasswordMaxLength},
				Bearer:           bearerAuthenticator,
			})

			return app.Services{
				Components: []app.Component{bootstrap, sessionCleanup, upstreamClients, serverHealth},
				Readiness:  readiness,
				HTTP:       server,
			}, nil
		},
	}, nil
}

type readinessPinger interface {
	Ping(context.Context) error
}

type readinessProbe interface {
	Ready(context.Context) (bool, error)
}

// newDependencyReadiness is the production readiness composition point. Keep
// it limited to dependencies that must be available for every request; server
// PowerDNS health remains scoped to server operations rather than process
// readiness.
func newDependencyReadiness(database readinessPinger, authorization, authentication readinessProbe) *observability.Readiness {
	return observability.NewReadiness(func(checkContext context.Context) error {
		if err := database.Ping(checkContext); err != nil {
			return err
		}
		if ready, err := authorization.Ready(checkContext); err != nil || !ready {
			if err != nil {
				return err
			}
			return errors.New("authorization is not ready")
		}
		if ready, err := authentication.Ready(checkContext); err != nil || !ready {
			if err != nil {
				return err
			}
			return errors.New("authentication is not ready")
		}
		return nil
	})
}
