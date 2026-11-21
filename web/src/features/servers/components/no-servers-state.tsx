import type { ReactNode } from 'react'
import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'

/** The shared starting point wherever an environment has no connections. */
export function NoServersState({
  canManage,
  action,
  readOnlyAction,
}: {
  canManage: boolean
  action: ReactNode
  readOnlyAction?: ReactNode
}) {
  return (
    <OperationalEmptyState
      surface="canvas"
      title="No DNS connections configured"
      blocked={
        !canManage
          ? 'Server creation is restricted to environment owners and administrators.'
          : undefined
      }
      steps={[
        {
          label: 'Configure server',
          detail: 'Choose a provider and enter its connection settings.',
        },
        {
          label: 'Create a zone',
          detail: 'Check the connection, then create a zone on the server.',
        },
      ]}
      actions={canManage ? action : readOnlyAction}
    />
  )
}
