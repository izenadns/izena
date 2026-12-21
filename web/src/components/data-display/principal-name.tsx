import type { ReactNode } from 'react'

import { StatusIndicator } from '@/components/feedback/status-mark'
import { type StatusTone } from '@/components/feedback/status-tone'

type PrincipalKind = 'user' | 'group' | 'service_account' | 'system'

const principalTones: Record<PrincipalKind, StatusTone> = {
  user: 'primary',
  group: 'warning',
  service_account: 'violet',
  system: 'muted',
}

function principalKindTone(kind: PrincipalKind): StatusTone {
  return principalTones[kind]
}

/** Shared principal name treatment for directories, grants, and activity. */
export function PrincipalName({
  kind,
  children,
  detail,
  description,
}: {
  kind: PrincipalKind
  children: ReactNode
  detail?: string | undefined
  description?: string | undefined
}) {
  return (
    <div className="min-w-0">
      <div className="principal-name">
        <StatusIndicator
          tone={principalKindTone(kind)}
          label={kind.replaceAll('_', ' ')}
        />
        <span className="min-w-0 [overflow-wrap:anywhere]">{children}</span>
      </div>
      {detail && detail !== children ? (
        <div className="technical-value [overflow-wrap:anywhere]">{detail}</div>
      ) : null}
      {description ? (
        <div className="text-text-muted text-control mt-1 [overflow-wrap:anywhere]">
          {description}
        </div>
      ) : null}
    </div>
  )
}
