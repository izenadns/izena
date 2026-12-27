package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/admission"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/jobs"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/serviceaccount"
)

// Load infrastructure before startup. Build resource services once the database
// and embedded identity stores are ready.
type resourceLoader func(*config.Config, *db.Pool, *observability.Telemetry) ([]app.Component, resourceBuilder, error)
type resourceBuilder func(context.Context, context.Context, resourceDependencies) (resourceServices, error)

type resourceDependencies struct {
	database      *migratedDatabase
	authorizer    *authz.RequestAuthorizer
	relationships *authz.RelationshipAdapter
	locker        resourceAccess
	audits        *audit.Writer
}

type resourceServices struct {
	resourceHandlers
	census    *census.Service
	inventory []census.InventorySource
	queue     *db.JobQueue
	catalog   access.TargetCatalog
	tracker   access.ItemTracker
}

func newDependencies(cfg *config.Config, ctx context.Context, telemetry *observability.Telemetry, load resourceLoader) (app.Dependencies, error) {
	pool, err := db.NewPool(cfg.DatabaseURL(), cfg.Database)
	if err != nil {
		return app.Dependencies{}, err
	}
	if telemetry != nil {
		pool.SetTracer(telemetry.Tracer())
	}
	metrics := telemetry.Metrics()
	masterKey, err := cfg.EncryptionMasterKey()
	if err != nil {
		return app.Dependencies{}, err
	}
	authentication, err := dex.NewRuntime(cfg.DatabaseURL(), cfg.Database.StartupTimeout, pool, cfg.PublicURL, masterKey, cfg.IdentityProviders, cfg.Session)
	if err != nil {
		return app.Dependencies{}, err
	}
	providers := authentication.EnabledProviders()
	groupProviders := authentication.DirectoryGroupProviders()
	directory, err := identity.NewDirectory(pool, providers)
	if err != nil {
		return app.Dependencies{}, err
	}
	authorization, err := authz.NewRuntime(pool, cfg.DatabaseURL(), cfg.Database.StartupTimeout, directory)
	if err != nil {
		return app.Dependencies{}, err
	}

	components, buildResources, err := load(cfg, pool, telemetry)
	if err != nil {
		return app.Dependencies{}, err
	}
	var infrastructure []app.Component
	if cfg.Telemetry.Prometheus.Enabled {
		infrastructure = append(infrastructure, newMetricsServer(cfg.Telemetry.Prometheus.Address, telemetry.MetricsHandler(), cfg.HTTP))
	}
	database := &migratedDatabase{Pool: pool, masterKey: masterKey}
	infrastructure = append(infrastructure, database, authorization, authentication)
	infrastructure = append(infrastructure, components...)

	return app.Dependencies{
		Telemetry:      telemetry,
		Infrastructure: infrastructure,
		BuildServices: func() (app.Services, error) {
			relationships, err := authorization.Adapter()
			if err != nil {
				return app.Services{}, err
			}
			requestAuthorizer, err := authz.NewRequestAuthorizer(relationships.ResourceRole, allowsBrowserPrincipal, pool.ActiveAPIToken, metrics.ObserveAuthz)
			if err != nil {
				return app.Services{}, err
			}
			auditService, err := audit.NewService(pool, requestAuthorizer, relationships.ListEnvironmentPaths)
			if err != nil {
				return app.Services{}, err
			}
			if metrics != nil {
				// Pool startup holds its mutex while retrying. Keep scrapes responsive
				// until the database is ready to report its connection counts.
				metrics.SetDBPoolStats(func() observability.DBPoolStats {
					stats := pool.Stats()
					return observability.DBPoolStats{Acquired: int64(stats.Acquired), Idle: int64(stats.Idle)}
				})
				metrics.SetAuditFinalizationFailures(auditService.Writer().FinalizationFailureCount)
			}
			sessions, err := session.NewService(pool, directory, authentication, session.Config{
				AdmissionLocker:   pool,
				LoginStateTimeout: cfg.Session.LoginStateTimeout, CookieName: session.BrowserCookieName(cfg.PublicURL),
				SyncDirectoryGroups: func(ctx context.Context, user db.UserRecord, groups []string) error {
					if !slices.Contains(groupProviders, user.IdentityProvider) {
						return nil
					}
					ids, err := pool.DirectoryGroupIDs(ctx, user.IdentityProvider, groups)
					if err != nil {
						return err
					}
					return relationships.ReplaceDirectoryGroupMemberships(ctx, user.ID, ids)
				},
			})
			if err != nil {
				return app.Services{}, err
			}
			mutationLocker := browserMutationLocker{locker: pool, sessions: sessions}
			bindingContext, cancelBindings := context.WithTimeout(ctx, cfg.Database.StartupTimeout)
			defer cancelBindings()
			if err := pool.Lock(bindingContext, func(ctx context.Context) error {
				staleGroups, err := pool.DirectoryGroupsWithoutSources(ctx, groupProviders)
				if err != nil {
					return err
				}
				for _, id := range staleGroups {
					if err := relationships.ClearDirectoryGroupMemberships(ctx, id); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return app.Services{}, fmt.Errorf("clear disconnected directory memberships: %w", err)
			}
			services, err := buildResources(ctx, bindingContext, resourceDependencies{
				database: database, authorizer: requestAuthorizer, relationships: relationships, locker: resourceAccess{mutationLocker, pool}, audits: auditService.Writer(),
			})
			if err != nil {
				return app.Services{}, err
			}
			administration := access.NewAdministration(relationships, pool)
			groupService, err := group.NewService(pool, relationships, requestAuthorizer, mutationLocker, groupProviders...)
			if err != nil {
				return app.Services{}, err
			}
			globalServiceAccountService, err := serviceaccount.NewGlobalService(pool, pool, requestAuthorizer, mutationLocker, administration, authentication)
			if err != nil {
				return app.Services{}, err
			}
			personalTokens, err := serviceaccount.NewPersonalTokenService(pool, relationships, authentication, mutationLocker)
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
			userService, err := identity.NewUserService(pool, authentication, requestAuthorizer, administration, credentialRevoker, providers, mutationLocker)
			if err != nil {
				return app.Services{}, err
			}
			bearerAuthenticator, err := serviceaccount.NewBearerAuthenticator(requestAuthorizer, authentication)
			if err != nil {
				return app.Services{}, err
			}
			password := cfg.BootstrapAdminPassword()
			defer clear(password)
			machineSecret := cfg.BootstrapServiceAccountSecret()
			defer clear(machineSecret)
			bootstrap, err := identity.NewBootstrapper(pool, authentication, relationships, cfg.Bootstrap, password, machineSecret, cfg.Database.StartupTimeout, providers)
			if err != nil {
				return app.Services{}, err
			}
			queue := services.queue
			components := []app.Component{bootstrap, queue}
			if cfg.Telemetry.Metrics.Enabled || cfg.Telemetry.Prometheus.Enabled {
				publisher := census.NewPublisher(pool, services.inventory...)
				if err := telemetry.RegisterCensus(publisher); err != nil {
					return app.Services{}, err
				}
				components = append(components, publisher)
			}
			accessService, err := access.NewService(requestAuthorizer, relationships, pool, mutationLocker, services.catalog, services.tracker)
			if err != nil {
				return app.Services{}, err
			}
			readiness := observability.NewReadiness(queue.Ready, authorization.Ready)
			dexHandler, err := authentication.Handler()
			if err != nil {
				return app.Services{}, err
			}
			authenticationAdmission, err := admission.NewLimiter(pool, masterKey)
			if err != nil {
				return app.Services{}, err
			}
			server := newHTTPServer(cfg, ctx, httpDependencies{
				Telemetry:        telemetry,
				Authentication:   dexHandler,
				Readiness:        readiness,
				Sessions:         sessions,
				Users:            userService,
				Environments:     environmentService,
				Census:           services.census,
				resourceHandlers: services.resourceHandlers,
				Audits:           auditService,
				Groups:           groupService,
				GlobalAccounts:   globalServiceAccountService,
				PersonalTokens:   personalTokens,
				Access:           accessService,
				Authorizer:       requestAuthorizer,
				AdmissionLimiter: authenticationAdmission,
				PasswordPolicy:   passwordPolicyConfig{minLength: cfg.Session.PasswordMinLength, maxLength: cfg.Session.PasswordMaxLength},
				Bearer:           bearerAuthenticator,
			})

			return app.Services{
				Components:   components,
				DrainWorkers: queue.Drain,
				Readiness:    readiness,
				HTTP:         server,
			}, nil
		},
	}, nil
}

type censusAccess struct {
	*authz.RequestAuthorizer
	*session.Service
}

// migratedDatabase prepares application and River tables before either
// embedded store starts and before any queue begins to consume work.
type migratedDatabase struct {
	*db.Pool
	masterKey secrets.MasterKey
	workKey   secrets.MasterKey
}

func (d *migratedDatabase) Start(ctx context.Context) error {
	ctx, cancel := d.StartupContext(ctx)
	defer cancel()
	if err := d.Pool.Start(ctx); err != nil {
		return err
	}
	if err := d.Migrate(ctx); err != nil {
		return err
	}
	key, err := jobs.InstallationKey(ctx, d.Pool, d.masterKey)
	if err != nil {
		return err
	}
	d.workKey = key
	return nil
}
