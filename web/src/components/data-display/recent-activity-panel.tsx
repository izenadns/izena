import type { ReactNode } from 'react'
import { InspectorSection } from '@/components/layout/inspector-section'

export function RecentActivityPanel({
  action,
  children,
  loading,
  error,
  empty,
}: {
  action?: ReactNode
  children?: ReactNode
  loading?: ReactNode
  error?: ReactNode
  empty?: ReactNode
}) {
  return (
    <InspectorSection title="Recent activity" action={action}>
      {loading ?? error ?? children ?? (
        <p className="text-text-faint text-[12px]">
          {empty ?? 'No recorded activity.'}
        </p>
      )}
    </InspectorSection>
  )
}
