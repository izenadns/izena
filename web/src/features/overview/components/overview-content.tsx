import { DashboardLayout } from '@/components/layout/dashboard-layout'
import { DashboardGrid } from '@/components/layout/dashboard-section'
import { HatchSeparator } from '@/components/layout/hatch-separator'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { RecentAuditActivity } from '@/features/audit/components/recent-audit-activity'
import type { EnvironmentCensus } from '../api'
import { AuditActivityPanel } from './audit-activity-panel'
import { AuditByResourcePanel } from './audit-by-resource-panel'
import type { EnvironmentSummary } from '@/features/environments/context'
import type { useEnvironmentOverviewData } from '../hooks/use-environment-overview-data'

import { useInventoryExpiry } from '@/hooks/use-inventory-expiry'
import { productOverview } from '../product-overview'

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
  const { inventory } = productOverview
  const expired = useInventoryExpiry(
    inventory?.expiresAt(census.inventory),
    onRetryRefresh,
  )
  const panels = inventory?.render(environment, census.inventory, expired)
  if (panels?.empty) return panels.empty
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
      <div className="overview-heading border-border px-page-gutter border-b py-7 md:py-9">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
          <Badge>{environment.role ?? 'Scoped access'}</Badge>
          {panels?.freshness}
        </div>
        <h1 className="font-display mt-3 text-[34px] leading-[1.04] font-semibold tracking-[-0.02em] wrap-anywhere md:text-[46px] md:leading-[1.02]">
          {environment.name}
        </h1>
        {panels?.actions}
        {refreshFailed || expired ? (
          <div className="mt-4">
            <Alert variant="warn">
              <AlertDescription>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <span>
                    {expired
                      ? inventory?.expiredMessage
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

      <div className="bg-border grid grid-cols-1 gap-px">
        {panels?.summary}
        <DashboardGrid>
          <AuditActivityPanel days={census.audit_activity} />
          <AuditByResourcePanel byResource={census.audit_by_resource} />
        </DashboardGrid>
        {panels?.details}
      </div>

      <HatchSeparator />
    </DashboardLayout>
  )
}
