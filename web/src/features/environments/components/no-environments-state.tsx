import type { ReactNode } from 'react'
import type { useSystemAccess } from '@/features/auth/queries'
import { ErrorState } from '@/components/feedback/error-state'
import { LoadingState } from '@/components/feedback/loading-state'

import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'

export function NoEnvironmentsState({
  access,
  actions,
}: {
  access: ReturnType<typeof useSystemAccess>
  actions?: ReactNode
}) {
  const { available, capability, denied, isSystemAdmin: canCreate } = access
  if (!available || capability.isPending)
    return <LoadingState title="Checking administrator access…" />
  if (capability.isError && !denied)
    return (
      <ErrorState
        title="Administrator access could not be verified"
        description="Try again to check whether you can create environments."
        retry={() => void capability.refetch()}
      />
    )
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
                detail: 'Name the environment your team will work in.',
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
