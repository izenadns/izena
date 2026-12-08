import type { ReactNode } from 'react'

import { InspectorSection } from '@/components/layout/inspector-section'
import { Button } from '@/components/ui/button'

export function RecentActivityPanel({
  action,
  isLoading = false,
  isError = false,
  onRetry,
  empty = 'No recorded activity.',
  children,
}: {
  action?: ReactNode
  isLoading?: boolean
  isError?: boolean
  onRetry?: () => void
  empty?: ReactNode
  children?: ReactNode
}) {
  const retry = onRetry && (
    <Button variant="outline" size="compact" onClick={onRetry}>
      Retry
    </Button>
  )
  return (
    <InspectorSection title="Recent activity" action={action}>
      {isLoading && !children ? (
        <p className="text-text-faint text-[12px]">Loading activity…</p>
      ) : isError && !children ? (
        <div className="space-y-2.5">
          <p className="field-error" role="alert">
            Activity could not be loaded.
          </p>
          {retry}
        </div>
      ) : children ? (
        <div className="space-y-2.5">
          {isError ? (
            <div
              className="border-border bg-surface-muted flex items-center justify-between gap-2 border px-2.5 py-1.5 text-[11.5px]"
              role="status"
            >
              <span className="text-text-muted">Activity refresh failed.</span>
              {retry}
            </div>
          ) : null}
          {children}
        </div>
      ) : (
        <p className="text-text-faint text-[12px]">{empty}</p>
      )}
    </InspectorSection>
  )
}
