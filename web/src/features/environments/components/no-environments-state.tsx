import type { ReactNode } from 'react'

import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'

export function NoEnvironmentsState({
  canCreate,
  actions,
}: {
  canCreate: boolean
  actions?: ReactNode
}) {
  return (
    <OperationalEmptyState
      surface="canvas"
      title={canCreate ? 'No environments configured' : 'No environment access'}
      blocked={
        !canCreate
          ? 'Ask an administrator to grant you access to an environment.'
          : undefined
      }
      steps={
        canCreate
          ? [
              {
                label: 'Create an environment',
                detail:
                  'Name an environment and configure its first PowerDNS server.',
              },
              {
                label: 'Grant access',
                detail: 'Give operators access to the environment.',
              },
            ]
          : []
      }
      actions={canCreate ? actions : undefined}
    />
  )
}
