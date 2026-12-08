import {
  formatUTCActivityDate,
  formatUTCTime,
  formatUTCTimestamp,
} from '@/lib/format/date'
import type { ReactNode } from 'react'

import {
  statusToneMarkerClass,
  type StatusTone,
} from '@/components/feedback/status-tone'

/** Shared compact event row used by overview and operational inspectors. */
export function RecentActivityEntry({
  timestamp,
  action,
  resource,
  tone = 'muted',
}: {
  timestamp: string
  action: ReactNode
  resource: ReactNode
  tone?: StatusTone
}) {
  const activityDate = formatUTCActivityDate(timestamp)
  return (
    <div className="recent-activity-entry relative pl-3">
      <span
        className={`absolute top-0 bottom-0 left-0 w-[2px] ${statusToneMarkerClass(tone)}`}
        aria-hidden="true"
      />
      <div className="text-text-muted text-[11.5px]">
        <time
          dateTime={timestamp}
          title={formatUTCTimestamp(timestamp)}
          className="mono text-text-faint"
        >
          {activityDate ? `${activityDate}, ` : null}
          <span>{formatUTCTime(timestamp)}</span>
        </time>{' '}
        {action}
        {tone === 'error' ? (
          <span className="text-error font-medium"> · failed</span>
        ) : tone === 'warning' ? (
          <span className="text-text-muted"> · unconfirmed</span>
        ) : tone === 'success' ? (
          <span className="sr-only"> (succeeded)</span>
        ) : null}
      </div>
      <div className="activity-resource-label">{resource}</div>
    </div>
  )
}
