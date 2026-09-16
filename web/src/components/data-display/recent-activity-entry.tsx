import { formatUTCTime } from '@/lib/format/date'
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
  return (
    <div className="recent-activity-entry relative pl-3">
      <span
        className={`absolute top-0 bottom-0 left-0 w-[2px] ${statusToneMarkerClass(tone)}`}
        aria-hidden="true"
      />
      <div className="text-text-muted text-[11.5px]">
        <span className="mono text-text-faint">{formatUTCTime(timestamp)}</span>{' '}
        {action}
      </div>
      <div className="activity-resource-label">{resource}</div>
    </div>
  )
}
