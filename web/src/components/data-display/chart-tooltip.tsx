import type { PointerEvent, ReactNode } from 'react'

import { cn } from '@/lib/utils'

// Recharts anchors item tooltips at the tile or sector center. Move only
// the tooltip as the pointer travels within the same item.
export const pointerTooltipStyle = {
  zIndex: 20,
  outline: 'none',
  transform: 'var(--tooltip-position)',
}

export function trackTooltipPointer({
  currentTarget,
  clientX,
  clientY,
}: PointerEvent<HTMLDivElement>) {
  const { left, top } = currentTarget.getBoundingClientRect()
  const x = clientX - left - currentTarget.clientLeft
  const y = clientY - top - currentTarget.clientTop
  const dx = clientX > window.innerWidth / 2 ? 'calc(-100% - 10px)' : '10px'
  const dy = clientY > window.innerHeight / 2 ? 'calc(-100% - 10px)' : '10px'
  currentTarget.style.setProperty(
    '--tooltip-position',
    `translate(${x}px, ${y}px) translate(${dx}, ${dy})`,
  )
}

type ChartTooltipRow = {
  key: string
  color: string
  label: ReactNode
  value: ReactNode
  share: string
}

/**
 * Sharp zero-radius tooltip surface shared by telemetry charts. Renders each
 * row inline with its indicator square, capitalized muted label, mono count, and share.
 */
export function ChartTooltip({
  header,
  headerTechnical = false,
  meta,
  metaTechnical = false,
  rows,
}: {
  header: ReactNode
  headerTechnical?: boolean
  meta?: ReactNode
  metaTechnical?: boolean
  rows: readonly ChartTooltipRow[]
}) {
  return (
    <div className="border-border-strong bg-surface border px-2.5 py-1.5 text-[11.5px] whitespace-nowrap">
      <div className="flex items-baseline justify-between gap-3">
        <span
          className={cn(
            'font-medium text-[var(--text)]',
            headerTechnical && 'mono',
          )}
        >
          {header}
        </span>
        {meta ? (
          <span
            className={cn(
              'text-text-faint text-[10px]',
              metaTechnical && 'mono',
            )}
          >
            {meta}
          </span>
        ) : null}
      </div>
      <div className="mt-1 flex flex-col gap-1">
        {rows.map((row) => (
          <div key={row.key} className="flex items-baseline gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block size-[6px] shrink-0 self-center"
              style={{ backgroundColor: row.color }}
            />
            <span className="text-text-muted">{row.label}</span>
            <span className="mono font-semibold text-[var(--text)]">
              {row.value}
            </span>
            <span className="mono text-text-muted">{row.share}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
