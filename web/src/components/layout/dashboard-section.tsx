import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

const dashboardColumns = {
  split: '@4xl:grid-cols-2',
  wide: '@7xl:grid-cols-2',
  triple: '@xl:grid-cols-3',
}

export function DashboardGrid({
  children,
  variant = 'split',
}: {
  children: ReactNode
  variant?: keyof typeof dashboardColumns
}) {
  return (
    <div className="@container flex flex-1 flex-col">
      <div
        className={cn(
          'bg-border grid flex-1 grid-cols-1 gap-px',
          dashboardColumns[variant],
        )}
      >
        {children}
      </div>
    </div>
  )
}

/** Ruled working-surface panel used inside dashboard grids. */
export function DashboardSection({
  title,
  pending = false,
  pendingMessage = 'Gathering initial environment metrics…',
  emptyMessage,
  flush = false,
  onMouseLeave,
  children,
}: {
  title: ReactNode
  pending?: boolean
  pendingMessage?: ReactNode
  emptyMessage?: ReactNode
  flush?: boolean
  onMouseLeave?: () => void
  children: ReactNode
}) {
  return (
    <section
      aria-busy={pending || undefined}
      onMouseLeave={onMouseLeave}
      className="bg-canvas flex min-w-0 flex-col"
    >
      <div className="page-section-bar">
        <h2 className="label">{title}</h2>
      </div>
      {pending ? (
        <p className="page-body-copy">{pendingMessage}</p>
      ) : emptyMessage ? (
        <p className="page-body-copy">{emptyMessage}</p>
      ) : (
        <div
          className={cn(
            'flex flex-1 flex-col',
            !flush && 'px-page-gutter py-4',
          )}
        >
          {children}
        </div>
      )}
    </section>
  )
}
