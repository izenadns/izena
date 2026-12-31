package main

import (
	"context"
	"fmt"

	"github.com/izenadns/izena-connector-interface/connector"

	"github.com/izenadns/izena/internal/app"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/config"
	connectorhost "github.com/izenadns/izena/internal/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/jobs"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/server"
)

type connectorLoader func(connectorhost.HTTPOptions) ([]*connectorhost.Provider, error)

func dnsResources(loadConnectors connectorLoader) resourceLoader {
	return func(cfg *config.Config, pool *db.Pool, telemetry *observability.Telemetry) ([]app.Component, resourceBuilder, error) {
		metrics := telemetry.Metrics()
		upstreamHTTP := connectorhost.HTTPOptions{
			Admission: pool, Limits: cfg.DNS.ProviderLimits, MutationSlots: server.MutationSlots(pool.DNSWriteCapacity()),
			Timeout: cfg.UpstreamHTTP.Timeout, ActionTimeout: cfg.DNS.MutationTimeout,
			MaxIdleConns: cfg.UpstreamHTTP.MaxIdleConns, MaxIdleConnsPerHost: cfg.UpstreamHTTP.MaxIdleConnsPerHost,
		}
		if metrics != nil {
			upstreamHTTP.Metrics = metrics
		}
		if telemetry != nil {
			upstreamHTTP.Tracer = telemetry.Tracer()
		}
		bundled, err := loadConnectors(upstreamHTTP)
		if err != nil {
			return nil, nil, err
		}
		var infrastructure []app.Component
		bundledProviders := make([]connector.Provider, 0, len(bundled))
		for _, provider := range bundled {
			bundledProviders = append(bundledProviders, provider)
			infrastructure = append(infrastructure, provider)
		}

		build := func(ctx, bindingContext context.Context, deps resourceDependencies) (resourceServices, error) {
			database, relationships := deps.database, deps.relationships
			dnsProviders, err := server.NewRegistry(bundledProviders...)
			if err != nil {
				return resourceServices{}, err
			}
			if err := dnsProviders.RefreshBindings(bindingContext, pool); err != nil {
				return resourceServices{}, fmt.Errorf("refresh DNS connection bindings: %w", err)
			}
			reports := census.NewReports(pool, database.workKey)
			serverService, err := server.NewService(pool, deps.authorizer, relationships, deps.locker, database.masterKey, database.workKey, dnsProviders, reports)
			if err != nil {
				return resourceServices{}, err
			}
			shared, err := pool.ActiveSharedServers(bindingContext)
			if err != nil {
				return resourceServices{}, err
			}
			if err := serverService.RevalidateRoutes(ctx, shared, cfg.DNS.HealthTimeout); err != nil {
				return resourceServices{}, fmt.Errorf("revalidate shared DNS routes: %w", err)
			}
			var providerIDs []string
			for _, provider := range serverService.ProviderDescriptions() {
				providerIDs = append(providerIDs, provider.ID)
			}
			directory, err := census.NewDirectoryService(reports, pool, censusAccess{deps.authorizer, deps.locker.sessions}, relationships.ListEnvironmentPaths, deps.locker)
			if err != nil {
				return resourceServices{}, err
			}
			queue := jobs.NewDNS(pool, serverService, reports, jobs.Config{
				AuditRetention: cfg.AuditRetention,
				Providers:      providerIDs, ActionTimeout: cfg.DNS.MutationTimeout, HealthTimeout: cfg.DNS.HealthTimeout, Key: database.workKey, Metrics: metrics,
			})
			zoneService, err := dns.NewService(serverService, dns.Options{
				EditKey: database.masterKey, WorkKey: database.workKey, ActionTimeout: cfg.DNS.MutationTimeout, Audit: deps.audits,
				ZoneGrantCleaner: relationships, Dispatches: pool, Flush: queue.EnqueueFlush,
			})
			if err != nil {
				return resourceServices{}, err
			}

			return resourceServices{resourceHandlers: resourceHandlers{Servers: serverService, Zones: zoneService, Directory: directory}, census: directory.Service, inventory: []census.InventorySource{reports}, queue: queue.JobQueue, catalog: serverService, tracker: reports}, nil
		}
		return infrastructure, build, nil
	}
}
