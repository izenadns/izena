import { RecentActivityEntry } from '@/components/data-display/recent-activity-entry'
import { RecentActivityPanel } from '@/components/data-display/recent-activity-panel'
import { auditResourceLabel, auditStatusTone } from '../display'
import type { useEnvironmentAudit } from '../queries'
import { AuditTrailLink } from './audit-trail-link'

type RecentEvents = Pick<
  ReturnType<typeof useEnvironmentAudit>,
  'data' | 'isPending' | 'isError' | 'refetch'
>

export function RecentAuditActivity({
  query,
  empty,
  ...scope
}: {
  environmentId: string
  serverId?: string
  zoneId?: string
  query: RecentEvents
  empty?: string
}) {
  const events = query.data?.items
  return (
    <RecentActivityPanel
      action={<AuditTrailLink {...scope} size="compact" variant="outline" />}
      isLoading={query.isPending}
      isError={query.isError}
      onRetry={() => void query.refetch()}
      empty={empty}
    >
      {events?.length ? (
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
  )
}
