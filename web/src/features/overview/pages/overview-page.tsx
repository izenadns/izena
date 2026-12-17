import { useEnvironmentCatalog } from '@/features/environments/queries'
import { Link } from '@tanstack/react-router'

import { RecentActivityEntry } from '@/components/data-display/recent-activity-entry'
import { RecentActivityPanel } from '@/components/data-display/recent-activity-panel'
import { EmptyState } from '@/components/feedback/empty-state'
import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { StatusIndicator } from '@/components/feedback/status-mark'
import { DashboardLayout } from '@/components/layout/dashboard-layout'
import { DashboardGrid } from '@/components/layout/dashboard-section'
import { HatchSeparator } from '@/components/layout/hatch-separator'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { useNow } from '@/hooks/use-now'
import { isApiError } from '@/lib/api/errors'
import type { EnvironmentCensus } from '../api'
import { formatMetricsFreshness } from '../census-summary'
import { AuditActivityPanel } from '../components/audit-activity-panel'
import { AuditByResourcePanel } from '../components/audit-by-resource-panel'
import { RecordsByTypePanel } from '../components/records-by-type-panel'
import { ZonePosturePanel } from '../components/zone-posture-panel'
import { ZonesByServerPanel } from '../components/zones-by-server-panel'
import { useEnvironmentOverviewData } from '../hooks/use-environment-overview-data'

function MetricsFreshnessBadge({
  collectedAt,
  unavailable,
}: {
  collectedAt: string | null | undefined
  unavailable: boolean
}) {
  const now = useNow()
  const freshness = formatMetricsFreshness(collectedAt, now)
  if (unavailable) {
    return (
      <span className="text-text-muted text-[12px]">Inventory unavailable</span>
    )
  }
  const indicatorLabel =
    freshness.tone === 'warning'
      ? 'Metrics stale'
      : freshness.tone === 'success'
        ? 'Metrics current'
        : undefined

  return (
    <span
      className="text-text-muted inline-flex items-center gap-1.5 text-[12px]"
      title={freshness.fullTimestamp}
    >
      <StatusIndicator
        tone={freshness.tone}
        size="small"
        {...(indicatorLabel ? { label: indicatorLabel } : {})}
      />
      <span>{freshness.statusLabel}</span>
    </span>
  )
}

function OverviewContent({
  environment,
  census,
  auditQuery,
  refreshFailed = false,
  onRetryRefresh,
}: {
  environment: EnvironmentSummary
  census: EnvironmentCensus
  auditQuery: ReturnType<typeof useEnvironmentOverviewData>['auditQuery']
  refreshFailed?: boolean
  onRetryRefresh?: () => void
}) {
  const canManage = environment.role === 'owner' || environment.role === 'admin'
  const servers = census.servers

  if (servers.length === 0) {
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
        readOnlyAction={
          !environment.role ? (
            <Button asChild variant="outline">
              <Link
                to="/environments/$environmentId/zones"
                params={{ environmentId: environment.id }}
              >
                Open DNS workbench
              </Link>
            </Button>
          ) : undefined
        }
      />
    )
  }

  const events = auditQuery.data?.items ?? []
  const hasReadableServer = servers.some((server) => server.zones_read)

  return (
    <DashboardLayout
      inspector={
        <RecentActivityPanel
          action={
            <AuditTrailLink
              environmentId={environment.id}
              size="compact"
              variant="outline"
            />
          }
          isLoading={auditQuery.isPending}
          isError={auditQuery.isError}
          onRetry={() => void auditQuery.refetch()}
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
      }
    >
      <div className="border-border px-page-gutter relative overflow-hidden border-b py-7 md:py-9">
        <div className="gridlines pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
            <Badge>{environment.role ?? 'Scoped access'}</Badge>
            <MetricsFreshnessBadge
              unavailable={!census.refresh_pending && !census.collected_at}
              collectedAt={census.collected_at}
            />
          </div>
          <h1 className="font-display mt-3 text-[34px] leading-[1.04] font-semibold tracking-[-0.02em] wrap-anywhere md:text-[46px] md:leading-[1.02]">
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
          {refreshFailed ? (
            <div className="mt-4">
              <Alert variant="warn">
                <AlertDescription>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span>
                      Metrics refresh failed — showing the last available
                      snapshot.
                    </span>
                    {onRetryRefresh ? (
                      <Button
                        variant="outline"
                        size="compact"
                        onClick={onRetryRefresh}
                      >
                        Retry
                      </Button>
                    ) : null}
                  </div>
                </AlertDescription>
              </Alert>
            </div>
          ) : null}
        </div>
      </div>

      <div className="bg-border grid grid-cols-1 gap-px">
        <ZonesByServerPanel servers={servers} />
        <DashboardGrid>
          <AuditActivityPanel days={census.audit_activity} />
          <AuditByResourcePanel byResource={census.audit_by_resource} />
        </DashboardGrid>
        <DashboardGrid variant="wide">
          <RecordsByTypePanel
            records={census.records}
            hasReadableServer={hasReadableServer}
          />
          <ZonePosturePanel zones={census.zones} />
        </DashboardGrid>
      </div>

      <HatchSeparator />
    </DashboardLayout>
  )
}

export function OverviewPage({
  environmentId,
}: { environmentId?: string } = {}) {
  const catalog = useEnvironmentCatalog()
  const canCreate = useSystemAdminCapability({
    enabled: catalog.isSuccess && catalog.data.items.length === 0,
  })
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
    environment ? selectedEnvironmentId : undefined,
  )

  if (catalog.isPending && !catalog.data)
    return <LoadingState title="Loading environment overview…" />
  if (catalog.isError && !catalog.data) {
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
  if (
    (overview.censusQuery.isError &&
      isApiError(overview.censusQuery.error) &&
      overview.censusQuery.error.status === 403) ||
    (overview.auditQuery.isError &&
      isApiError(overview.auditQuery.error) &&
      overview.auditQuery.error.status === 403)
  ) {
    return <ForbiddenState />
  }
  if (
    selectedEnvironmentId &&
    overview.censusQuery.isPending &&
    !overview.censusQuery.isError
  )
    return <LoadingState title="Loading environment overview…" />
  if (
    overview.censusQuery.isError &&
    (!overview.censusQuery.data ||
      (isApiError(overview.censusQuery.error) &&
        overview.censusQuery.error.status === 404))
  ) {
    return (
      <ErrorState
        title="Environment overview could not be loaded"
        description={
          isApiError(overview.censusQuery.error)
            ? overview.censusQuery.error.message
            : 'Metrics could not be loaded for this environment.'
        }
        retry={() => void overview.censusQuery.refetch()}
      />
    )
  }

  if (!catalog.data || catalog.data.items.length === 0)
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
  if (!environment || !overview.censusQuery.data)
    return (
      <EmptyState
        title="Choose an environment to continue"
        description="Your account does not currently have access to an operational DNS environment."
      />
    )

  return (
    <OverviewContent
      key={environment.id}
      environment={environment}
      census={overview.censusQuery.data}
      auditQuery={overview.auditQuery}
      refreshFailed={overview.censusQuery.isError}
      onRetryRefresh={() => void overview.censusQuery.refetch()}
    />
  )
}
