import { Link } from '@tanstack/react-router'
import { StatusIndicator } from '@/components/feedback/status-mark'
import { DashboardLayout } from '@/components/layout/dashboard-layout'
import { DashboardGrid } from '@/components/layout/dashboard-section'
import { HatchSeparator } from '@/components/layout/hatch-separator'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { RecentAuditActivity } from '@/features/audit/components/recent-audit-activity'
import type { EnvironmentSummary } from '@/features/environments/context'
import { NoServersState } from '@/features/servers/components/no-servers-state'
import { useInventoryExpiry } from '@/hooks/use-inventory-expiry'
import { useNow } from '@/hooks/use-now'
import type { EnvironmentCensus } from '../api'
import { formatMetricsFreshness } from '../census-summary'
import { AuditActivityPanel } from './audit-activity-panel'
import { AuditByResourcePanel } from './audit-by-resource-panel'
import { RecordsByTypePanel } from './records-by-type-panel'
import { ZonePosturePanel } from './zone-posture-panel'
import { ZonesByServerPanel } from './zones-by-server-panel'
import type { useEnvironmentOverviewData } from '../hooks/use-environment-overview-data'

function MetricsFreshnessBadge({
  collectedAt,
  pending,
  hasInventory,
}: {
  collectedAt: string | null | undefined
  pending: boolean
  hasInventory: boolean
}) {
  const now = useNow()
  if (!collectedAt && hasInventory) {
    // Selected-zone access can include counts without a collection time.
    return pending ? (
      <span className="text-text-muted text-[12px]">Refresh pending</span>
    ) : null
  }
  if (!pending && !collectedAt) {
    return (
      <span className="text-text-muted text-[12px]">Inventory unavailable</span>
    )
  }
  const freshness = formatMetricsFreshness(collectedAt, now, pending)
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

export function OverviewContent({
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
  onRetryRefresh: () => void
}) {
  const canManage = environment.role === 'owner' || environment.role === 'admin'
  const expired = useInventoryExpiry(census.expires_at, onRetryRefresh)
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

  const hasReadableServer = servers.some((server) => server.zones_read)

  return (
    <DashboardLayout
      inspector={
        <RecentAuditActivity
          query={auditQuery}
          environmentId={environment.id}
          empty="No activity recorded in this environment yet."
        />
      }
    >
      <div className="border-border px-page-gutter relative overflow-hidden border-b py-7 md:py-9">
        <div className="gridlines pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
            <Badge>{environment.role ?? 'Scoped access'}</Badge>
            <MetricsFreshnessBadge
              pending={census.refresh_pending}
              collectedAt={expired ? undefined : census.collected_at}
              hasInventory={hasReadableServer && !expired}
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
          {refreshFailed || expired ? (
            <div className="mt-4">
              <Alert variant="warn">
                <AlertDescription>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span>
                      {expired
                        ? 'Zone inventory expired. Refresh to see current totals.'
                        : 'Metrics refresh failed — showing the last available snapshot.'}
                    </span>

                    <Button
                      variant="outline"
                      size="compact"
                      onClick={onRetryRefresh}
                    >
                      Retry
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
            </div>
          ) : null}
        </div>
      </div>

      <div className="bg-border grid grid-cols-1 gap-px">
        {!expired && <ZonesByServerPanel servers={servers} />}
        <DashboardGrid>
          <AuditActivityPanel days={census.audit_activity} />
          <AuditByResourcePanel byResource={census.audit_by_resource} />
        </DashboardGrid>
        {!expired && (
          <DashboardGrid variant="wide">
            <RecordsByTypePanel
              records={census.records}
              hasReadableServer={hasReadableServer}
            />
            <ZonePosturePanel zones={census.zones} servers={census.servers} />
          </DashboardGrid>
        )}
      </div>

      <HatchSeparator />
    </DashboardLayout>
  )
}
