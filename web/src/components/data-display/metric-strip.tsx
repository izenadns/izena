import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

export function MetricStrip({
  children,
  stacked = false,
}: {
  children: ReactNode
  stacked?: boolean
}) {
  return (
    <div
      className={`border-border bg-border grid gap-px border-b ${stacked ? 'grid-cols-1' : 'grid-cols-2 sm:grid-cols-4'}`}
    >
      {children}
    </div>
  )
}

export function MetricCell({
  label,
  value,
  compact = false,
  technical = false,
}: {
  label: ReactNode
  value: ReactNode
  compact?: boolean
  technical?: boolean
}) {
  return (
    <div className="bg-surface min-w-0 px-[var(--metric-cell-padding,1.25rem)] py-4">
      <div className="label">{label}</div>
      <div
        className={cn(
          'font-display mt-2 truncate leading-none font-semibold tracking-tight',
          compact ? 'text-[14px]' : 'text-[28px]',
          technical && 'mono',
        )}
      >
        {value}
      </div>
    </div>
  )
}
