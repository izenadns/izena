import { Link } from '@tanstack/react-router'
import { StatusIndicator } from '@/components/feedback/status-mark'
import { DashboardGrid } from '@/components/layout/dashboard-section'
import { Button } from '@/components/ui/button'
import { NoServersState } from '@/features/servers/components/no-servers-state'
import { useNow } from '@/hooks/use-now'
import { formatMetricsFreshness } from './census-summary'
import { RecordsByTypePanel } from './components/records-by-type-panel'
import { ZonePosturePanel } from './components/zone-posture-panel'
import { ZonesByServerPanel } from './components/zones-by-server-panel'
import type { OverviewConfig } from './overview-config'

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

export const productOverview: OverviewConfig = {
  environmentColor: 'var(--record-metadata)',
  otherColor: 'var(--record-unknown)',
  resources: [
    { key: 'records', label: 'Records', color: 'var(--primary)' },
    { key: 'zones', label: 'Zones', color: 'var(--record-authority)' },
    { key: 'dnssec', label: 'DNSSEC', color: 'var(--record-security)' },
    { key: 'servers', label: 'Servers', color: 'var(--record-service)' },
  ],
  inventory: {
    expiresAt: (inventory) => inventory.expires_at,
    expiredMessage: 'Zone inventory expired. Refresh to see current totals.',
    render(environment, inventory, expired) {
      const canManage =
        environment.role === 'owner' || environment.role === 'admin'
      const servers = inventory.servers

      if (servers.length === 0) {
        return {
          empty: (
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
          ),
        }
      }

      const hasReadableServer = servers.some((server) => server.zones_read)

      return {
        freshness: (
          <MetricsFreshnessBadge
            pending={inventory.refresh_pending}
            collectedAt={expired ? undefined : inventory.collected_at}
            hasInventory={hasReadableServer && !expired}
          />
        ),
        actions: (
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
        ),
        summary: !expired && <ZonesByServerPanel servers={servers} />,
        details: !expired && (
          <DashboardGrid variant="wide">
            <RecordsByTypePanel
              records={inventory.records}
              hasReadableServer={hasReadableServer}
            />
            <ZonePosturePanel
              zones={inventory.zones}
              servers={inventory.servers}
            />
          </DashboardGrid>
        ),
      }
    },
  },
}
