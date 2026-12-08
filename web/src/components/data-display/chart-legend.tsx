import { useState } from 'react'

import { cn } from '@/lib/utils'

type ChartLegendColumns = 1 | 2 | 3

type ChartLegendItem = {
  key: string
  label: string
  color: string
  value: number | null
  share: string
  technical?: boolean
}

export function useChartHighlight<Item extends ChartLegendItem>(
  items: readonly Item[],
) {
  const [pinnedKey, setPinnedKey] = useState<string | null>(null)
  const [previewKey, setPreviewKey] = useState<string | null>(null)
  const active = items.find((item) => item.key === (previewKey ?? pinnedKey))

  return {
    items,
    active,
    activeKey: active?.key ?? null,
    pinnedKey,
    setPreviewKey,
    togglePinnedKey: (key: string) =>
      setPinnedKey((current) => (current === key ? null : key)),
    clearPreviewKey: () => setPreviewKey(null),
  }
}

export function formatChartShare(count: number | null, total: number): string {
  if (count === null) return '—'
  if (total <= 0 || count <= 0) return '0%'
  if (count >= total) return '100%'
  const pct = (count / total) * 100
  if (pct < 1) return '<1%'
  if (pct >= 99.5) return '>99%'
  return `${Math.round(pct)}%`
}

const gridColumnClasses: Record<ChartLegendColumns, string> = {
  1: 'grid-cols-1',
  2: 'grid-cols-1 @[300px]:grid-cols-2',
  3: 'grid-cols-1 @[300px]:grid-cols-2 @[520px]:grid-cols-3',
}

/**
 * Shared interactive legend grid for telemetry charts. Separates transient
 * hover/focus preview from click-pinned selection (`aria-pressed`).
 */
export function ChartLegend({
  highlight,
  columns = 1,
}: {
  highlight: ReturnType<typeof useChartHighlight>
  columns?: ChartLegendColumns
}) {
  const { items } = highlight
  if (items.length === 0) return null

  const { activeKey, pinnedKey, setPreviewKey, togglePinnedKey } = highlight
  const needsPair = columns > 1 && items.length % 2 === 1
  const threeColWideFillers = columns === 3 ? (3 - (items.length % 3)) % 3 : 0
  const compactSingleCol = columns === 1

  return (
    <div className="@container mt-3">
      <div
        className={cn(
          'border-border bg-border grid gap-px border',
          gridColumnClasses[columns],
        )}
      >
        {items.map((item) => {
          const isPinned = pinnedKey === item.key
          const isActive = activeKey === item.key
          return (
            <button
              key={item.key}
              type="button"
              aria-pressed={isPinned}
              onClick={() => togglePinnedKey(item.key)}
              onMouseEnter={() => setPreviewKey(item.key)}
              onMouseLeave={() => {
                if (isActive) setPreviewKey(null)
              }}
              onFocus={() => setPreviewKey(item.key)}
              onBlur={() => {
                if (isActive) setPreviewKey(null)
              }}
              onKeyDown={(event) => {
                if (event.key === 'Escape') {
                  if (isPinned) {
                    togglePinnedKey(item.key)
                  }
                  setPreviewKey(null)
                }
              }}
              className={cn(
                'focus-visible:outline-primary-deep flex w-full items-center justify-between py-1.5 text-left transition-colors focus-visible:z-10 focus-visible:outline-2 focus-visible:-outline-offset-2',
                compactSingleCol
                  ? 'gap-1 px-1.5 text-[11px] @[200px]:gap-2 @[200px]:px-2.5 @[200px]:text-[12px]'
                  : 'gap-2 px-2.5 text-[12px]',
                isActive
                  ? 'bg-surface-muted'
                  : 'bg-surface hover:bg-surface-muted',
              )}
            >
              <span
                className={cn(
                  'flex min-w-0 items-center',
                  compactSingleCol ? 'gap-1 @[200px]:gap-1.5' : 'gap-1.5',
                )}
              >
                <span
                  aria-hidden="true"
                  className="inline-block size-[6px] shrink-0"
                  style={{ backgroundColor: item.color }}
                />
                <span
                  title={item.label}
                  className={cn(
                    'truncate font-medium',
                    item.technical && 'mono',
                  )}
                >
                  {item.label}
                </span>
              </span>
              <span
                className={cn(
                  'ml-auto shrink-0 items-baseline text-right',
                  compactSingleCol
                    ? 'flex gap-1 @[200px]:grid @[200px]:grid-cols-[auto_2.25rem] @[200px]:gap-1.5'
                    : 'grid grid-cols-[auto_2.25rem] gap-1.5',
                )}
              >
                <span className="mono font-semibold">{item.value ?? '—'}</span>
                <span className="mono text-text-muted text-[11px]">
                  {item.share}
                </span>
              </span>
            </button>
          )
        })}
        {needsPair && (
          <div
            aria-hidden="true"
            className={cn(
              'bg-surface hidden @[300px]:block',
              columns === 3 && '@[520px]:hidden',
            )}
          />
        )}
        {Array.from({ length: threeColWideFillers }, (_, index) => (
          <div
            key={`filler-${index}`}
            aria-hidden="true"
            className="bg-surface hidden @[520px]:block"
          />
        ))}
      </div>
    </div>
  )
}
