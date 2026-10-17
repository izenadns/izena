import { useEnvironmentCatalog } from '@/features/environments/queries'
import { Link, Navigate } from '@tanstack/react-router'

import { EmptyState } from '@/components/feedback/empty-state'
import { ErrorState } from '@/components/feedback/error-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { DashboardLayout } from '@/components/layout/dashboard-layout'
import { MetricCell, MetricStrip } from '@/components/data-display/metric-strip'
import { RecentActivityEntry } from '@/components/data-display/recent-activity-entry'
import { RecentActivityPanel } from '@/components/data-display/recent-activity-panel'
import { StatusMark } from '@/components/feedback/status-mark'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { AuditTrailLink } from '@/features/audit/components/audit-trail-link'
import { auditResourceLabel, auditStatusTone } from '@/features/audit/display'
import { useSystemAdminCapability } from '@/features/auth/queries'
import { NoEnvironmentsState } from '@/features/environments/components/no-environments-state'
import {
  readRememberedEnvironment,
  resolveEnvironmentSelection,
  type EnvironmentSummary,
} from '@/features/environments/context'
import { NoServersState } from '@/features/servers/components/no-servers-state'
import { serverConnectionStatus } from '@/features/servers/status'
import { isApiError } from '@/lib/api/errors'
import { useEnvironmentOverviewData } from '../hooks/use-environment-overview-data'

function formatEndpoint(value: string): string {
  return value.replace(/^https?:\/\//, '')
}

function OverviewContent({
  environment,
  overview,
}: {
  environment: EnvironmentSummary
  overview: ReturnType<typeof useEnvironmentOverviewData>
}) {
  const { servers } = overview
  const zones = [...overview.zonesByServer.values()].flat()
  const zonesTotal = overview.zonesReady ? zones.length : null
  const healthyServers = servers.filter(
    (server) => server.last_test_status === 'passed',
  ).length
  const serverProblems = servers.filter(
    (server) => server.last_test_status !== 'passed',
  )
  const coverage =
    overview.signedZones !== null && zonesTotal !== null
      ? zonesTotal === 0
        ? 0
        : Math.round((overview.signedZones / zonesTotal) * 100)
      : null
  const events = overview.auditQuery.data?.items ?? []
  const canManage = environment.role === 'owner' || environment.role === 'admin'

  if (servers.length === 0)
    return (
      <NoServersState
        canManage={canManage}
        action={
          <Button asChild>
            <Link
              to="/environments/$environmentId/servers"
              params={{ environmentId: environment.id }}
            >
              Configure server
            </Link>
          </Button>
        }
      />
    )

  return (
    <DashboardLayout
      inspector={
        <>
          <MetricStrip stacked>
            <MetricCell
              label="Authoritative zones"
              value={zonesTotal === null ? '—' : String(zonesTotal)}
            />
            <MetricCell
              label="Configured servers"
              value={
                overview.totalServers === null
                  ? '—'
                  : String(overview.totalServers)
              }
            />
            <MetricCell
              label="DNSSEC configured"
              value={coverage === null ? '—' : `${coverage}%`}
            />
          </MetricStrip>
          <RecentActivityPanel
            action={
              <AuditTrailLink
                environmentId={environment.id}
                size="compact"
                variant="outline"
              />
            }
            loading={
              overview.auditQuery.isPending ? (
                <p className="text-text-faint text-[12.5px]">
                  Loading activity…
                </p>
              ) : undefined
            }
            error={
              overview.auditQuery.isError ? (
                <div>
                  <p className="field-error" role="alert">
                    The audit trail could not be read.
                  </p>
                  <Button
                    variant="outline"
                    size="compact"
                    onClick={() => void overview.auditQuery.refetch()}
                  >
                    Retry
                  </Button>
                </div>
              ) : undefined
            }
            empty="No activity recorded in this environment yet."
          >
            {events.length > 0 ? (
              <div>
                {events.map((event) => (
                  <RecentActivityEntry
                    key={event.id}
                    timestamp={event.created_at}
                    action={event.action}
                    resource={auditResourceLabel(event)}
                    tone={auditStatusTone(event.status)}
                  />
                ))}
              </div>
            ) : null}
          </RecentActivityPanel>
        </>
      }
    >
      <div className="border-border px-page-gutter relative overflow-hidden border-b py-7 md:py-9">
        <div className="gridlines pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative">
          <Badge>{environment.role}</Badge>
          <h1 className="font-display mt-3 text-[34px] leading-[1.04] font-semibold tracking-[-0.02em] md:text-[44px]">
            {environment.name}
          </h1>
          <div className="mt-5 flex flex-wrap items-center gap-2">
            <Button asChild>
              <Link
                to="/environments/$environmentId/zones"
                params={{ environmentId: environment.id }}
              >
                Open DNS workbench
              </Link>
            </Button>
            <Button asChild variant="outline">
              <Link
                to="/environments/$environmentId/servers"
                params={{ environmentId: environment.id }}
              >
                Configured servers
              </Link>
            </Button>
          </div>
        </div>
      </div>
      {serverProblems.length > 0 || overview.zonesError ? (
        <section className="border-border border-b">
          <div className="page-section-bar">
            <h2 className="label">Needs attention</h2>
          </div>
          {serverProblems.map((server) => {
            const status = serverConnectionStatus(
              server.last_test_status,
              server.last_test_code,
            )
            return (
              <div
                key={server.id}
                className="border-border px-page-gutter flex items-center justify-between gap-4 border-b py-3.5 last:border-b-0"
              >
                <div className="min-w-0 text-[13px]">
                  <span className="font-medium">{server.name}</span>
                  <span className="text-text-muted"> — {status.label}</span>
                </div>
                <Button asChild variant="outline" size="compact">
                  <Link
                    to="/environments/$environmentId/servers"
                    params={{ environmentId: environment.id }}
                    search={{ server: server.id }}
                  >
                    View connection
                  </Link>
                </Button>
              </div>
            )
          })}
          {overview.zonesError ? (
            <p className="page-body-copy">
              Zone data is unavailable for one or more connections.
            </p>
          ) : null}
        </section>
      ) : null}
      <section>
        <div className="page-section-bar">
          <h2 className="label">PowerDNS Authoritative connections</h2>
          <span className="text-text-faint text-[11px]">
            {servers.length} of {overview.totalServers} shown · {healthyServers}{' '}
            reachable
          </span>
        </div>
        {servers.map((server) => {
          const status = serverConnectionStatus(
            server.last_test_status,
            server.last_test_code,
          )
          const serverZones = overview.zonesByServer.get(server.id)
          return (
            <Link
              key={server.id}
              to="/environments/$environmentId/servers"
              params={{ environmentId: environment.id }}
              search={{ server: server.id }}
              className="border-border hover:bg-surface-muted px-page-gutter flex flex-wrap items-center justify-between gap-4 border-b py-4 transition-colors"
            >
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13px] font-medium">
                  {server.name}
                </div>
                <div className="text-text-muted mt-1 flex flex-wrap gap-x-4 gap-y-1 text-[11px]">
                  <span className="mono break-all">
                    {formatEndpoint(server.base_url)}
                  </span>
                  <span>
                    PowerDNS{' '}
                    <span className="mono">
                      {server.discovered_version ?? '—'}
                    </span>
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <span className="text-text-muted text-[12px]">
                  {serverZones === undefined ? '—' : serverZones.length}{' '}
                  {serverZones?.length === 1 ? 'zone' : 'zones'}
                </span>
                <StatusMark label={status.label} tone={status.variant} shrink />
              </div>
            </Link>
          )
        })}
      </section>
    </DashboardLayout>
  )
}

export function OverviewPage({
  environmentId,
}: { environmentId?: string } = {}) {
  const canCreate = useSystemAdminCapability()
  const catalog = useEnvironmentCatalog()
  const selectedEnvironmentId =
    environmentId ??
    resolveEnvironmentSelection(
      catalog.data?.items ?? [],
      undefined,
      readRememberedEnvironment(),
    )
  const environment = catalog.data?.items.find(
    ({ id }) => id === selectedEnvironmentId,
  )
  const overview = useEnvironmentOverviewData(
    environment?.role ? selectedEnvironmentId : undefined,
  )

  if (catalog.isPending)
    return <LoadingState title="Loading environment overview…" />
  if (catalog.isError) {
    return (
      <ErrorState
        title="Environment overview is unavailable"
        description={
          isApiError(catalog.error)
            ? catalog.error.message
            : 'The environment catalog could not be read.'
        }
        retry={() => void catalog.refetch()}
      />
    )
  }
  if (environment && !environment.role)
    return (
      <Navigate
        to="/environments/$environmentId/zones"
        params={{ environmentId: environment.id }}
        replace
      />
    )
  if (selectedEnvironmentId && !overview.serversReady && !overview.serversError)
    return <LoadingState title="Loading environment overview…" />
  if (overview.serversError)
    return (
      <ErrorState
        title="Environment overview could not be loaded"
        description={
          isApiError(overview.serversError)
            ? overview.serversError.message
            : 'The PowerDNS server service did not return this environment.'
        }
      />
    )

  if (catalog.data.items.length === 0)
    return (
      <NoEnvironmentsState
        canCreate={canCreate}
        actions={
          <Button asChild>
            <Link to="/environments">Create environment</Link>
          </Button>
        }
      />
    )
  if (!environment)
    return (
      <EmptyState
        title="Choose an environment to continue"
        description="Your account does not currently have access to an operational DNS environment."
      />
    )

  return <OverviewContent environment={environment} overview={overview} />
}
