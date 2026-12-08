import { useMemo, type ReactNode } from 'react'
import {
  ResponsiveContainer,
  Tooltip,
  Treemap,
  type TooltipContentProps,
  type TreemapNode,
} from 'recharts'

import { pointerTooltipStyle, trackTooltipPointer } from './chart-tooltip'

type TreemapChartItem = {
  key: string
  label: string
  value: number
  color: string
  technical?: boolean
}

function labelFitsTile(label: string, width: number, height: number): boolean {
  return width >= label.length * 6.8 + 10 && height >= 18
}

/**
 * Shared zero-radius squarified treemap styled with theme tokens.
 */
export function TreemapChart<Item extends TreemapChartItem>({
  ariaLabel,
  items,
  activeKey,
  onActiveChange,
  renderTooltip,
}: {
  ariaLabel: string
  items: readonly Item[]
  activeKey: string | null
  onActiveChange: (key: string | null) => void
  renderTooltip: (item: Item) => ReactNode
}) {
  const nodes = useMemo(() => {
    const total = items.reduce(
      (sum, item) => sum + (item.value > 0 ? item.value : 0),
      0,
    )
    const minShareAddend = items.length > 1 && total > 0 ? total * 0.003 : 0
    return items.map((item) => ({
      item,
      tileValue: item.value > 0 ? item.value + minShareAddend : 0,
    }))
  }, [items])

  return (
    <div
      role="img"
      aria-label={ariaLabel}
      onPointerEnter={trackTooltipPointer}
      onPointerMove={trackTooltipPointer}
      className="border-border-strong bg-canvas h-[176px] w-full border"
    >
      <ResponsiveContainer
        width="100%"
        height="100%"
        initialDimension={{ width: 520, height: 176 }}
      >
        <Treemap
          data={nodes}
          dataKey="tileValue"
          nameKey="item.label"
          nodeInset={2}
          nodeGap={2}
          isAnimationActive={false}
          onMouseEnter={(node) => {
            const item = node.item as Item | undefined
            if (item) onActiveChange(item.key)
          }}
          onMouseLeave={() => onActiveChange(null)}
          content={(node: TreemapNode) => {
            const item = node.item as Item | undefined
            if (!item || node.depth !== 1 || node.width < 1 || node.height < 1)
              return <g />
            const { key, label, color, technical = true } = item
            const isActive = activeKey === key
            const isDimmed = activeKey !== null && !isActive
            const showLabel = labelFitsTile(label, node.width, node.height)

            return (
              <g data-treemap-tile={label} opacity={isDimmed ? 0.35 : 1}>
                <rect
                  x={node.x + 0.5}
                  y={node.y + 0.5}
                  width={Math.max(0.5, node.width - 1)}
                  height={Math.max(0.5, node.height - 1)}
                  fill={
                    isActive
                      ? `color-mix(in oklab, ${color} 22%, var(--surface))`
                      : `color-mix(in oklab, ${color} 12%, var(--surface))`
                  }
                  stroke={
                    isActive
                      ? color
                      : `color-mix(in oklab, ${color} 38%, var(--border))`
                  }
                  strokeWidth={1}
                />
                {showLabel ? (
                  <text
                    x={node.x + 6}
                    y={node.y + 13}
                    fill={`color-mix(in oklab, ${color} 55%, var(--text))`}
                    fontSize={11}
                    fontWeight={500}
                    style={{
                      fontFamily: technical
                        ? 'var(--font-mono)'
                        : 'var(--font-sans)',
                      pointerEvents: 'none',
                    }}
                  >
                    {label}
                  </text>
                ) : null}
              </g>
            )
          }}
        >
          <Tooltip
            isAnimationActive={false}
            wrapperStyle={pointerTooltipStyle}
            content={({ active, payload }: TooltipContentProps) => {
              if (!active) return null
              const item = payload[0]?.payload?.item as Item | undefined
              return item ? renderTooltip(item) : null
            }}
          />
        </Treemap>
      </ResponsiveContainer>
    </div>
  )
}
