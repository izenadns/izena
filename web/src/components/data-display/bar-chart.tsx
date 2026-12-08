import { useState, type ReactNode } from 'react'
import {
  Bar,
  BarChart as RechartsBarChart,
  CartesianGrid,
  ReferenceArea,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type BarShapeProps,
  type MouseHandlerDataParam,
  type TooltipContentProps,
} from 'recharts'

const bandStyle = {
  fill: 'var(--primary)',
  fillOpacity: 0.1,
  stroke: 'none',
  pointerEvents: 'none',
} as const

// Use the tooltip's axis band, including empty space above or beside a bar.
function bandHover(onChange: (index: number | null) => void) {
  const preview = ({ activeIndex, isTooltipActive }: MouseHandlerDataParam) =>
    onChange(
      isTooltipActive && activeIndex != null ? Number(activeIndex) : null,
    )
  return {
    onMouseEnter: preview,
    onMouseMove: preview,
    onMouseLeave: () => onChange(null),
  }
}

type CategoryBarItem = {
  key: string
  label: string
  value: number
  color: string
}

export function computeEvenAxisMax(maxTotal: number): number {
  if (!Number.isFinite(maxTotal) || maxTotal <= 0) return 4
  return maxTotal % 2 === 0 ? maxTotal : maxTotal + 1
}

/**
 * Shared zero-radius stacked bar histogram styled with theme tokens.
 */
export function BarChart<Datum extends object>({
  ariaLabel,
  data,
  xKey,
  xTicks,
  formatXTick,
  yMax,
  series,
  activeSeries,
  renderTooltip,
}: {
  ariaLabel: string
  data: readonly Datum[]
  xKey: keyof Datum & string
  xTicks: string[]
  formatXTick: (value: string) => string
  yMax: number
  series: readonly { key: keyof Datum & string; color: string }[]
  activeSeries: (keyof Datum & string) | null
  renderTooltip: (datum: Datum) => ReactNode
}) {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null)
  const safeMax = computeEvenAxisMax(yMax)
  const effectiveActiveSeries = hoveredIndex === null ? activeSeries : null

  return (
    <div className="h-[176px] w-full">
      <ResponsiveContainer
        width="100%"
        height="100%"
        initialDimension={{ width: 520, height: 176 }}
      >
        <RechartsBarChart
          accessibilityLayer
          aria-label={`${ariaLabel}. Use the left and right arrow keys to inspect each day.`}
          data={data.map((datum, index) =>
            hoveredIndex !== null && hoveredIndex !== index
              ? { ...datum, fillOpacity: 0.22 }
              : datum,
          )}
          {...bandHover(setHoveredIndex)}
          margin={{ top: 8, right: 14, left: 0, bottom: 0 }}
          barCategoryGap={2}
        >
          <CartesianGrid
            vertical={false}
            stroke="var(--border)"
            strokeDasharray="3 3"
          />
          <XAxis
            dataKey={String(xKey)}
            interval={0}
            stroke="var(--border-strong)"
            tickLine={false}
            tick={{
              fill: 'var(--text-faint)',
              fontSize: 10,
              fontFamily: 'var(--font-sans)',
            }}
            ticks={xTicks}
            tickFormatter={formatXTick}
          />
          <YAxis
            width={36}
            allowDecimals={false}
            domain={[0, safeMax]}
            ticks={[0, safeMax / 2, safeMax]}
            axisLine={false}
            tickLine={false}
            tick={{
              fill: 'var(--text-faint)',
              fontSize: 10,
              fontFamily: 'var(--font-mono)',
            }}
          />
          {effectiveActiveSeries !== null &&
            data.map((datum) => {
              if (!(Number(datum[effectiveActiveSeries]) > 0)) return null
              const x = String(datum[xKey])
              return <ReferenceArea key={x} x1={x} x2={x} {...bandStyle} />
            })}
          <Tooltip
            isAnimationActive={false}
            cursor={bandStyle}
            wrapperStyle={{ zIndex: 20, outline: 'none' }}
            content={({ active, payload }: TooltipContentProps) => {
              if (!active) return null
              const datum = payload[0]?.payload as Datum | undefined
              return datum ? (
                <div role="status">{renderTooltip(datum)}</div>
              ) : null
            }}
          />
          {series.map((item) => (
            <Bar
              key={item.key}
              dataKey={String(item.key)}
              stackId="stack"
              fill={item.color}
              fillOpacity={
                effectiveActiveSeries !== null &&
                effectiveActiveSeries !== item.key
                  ? 0.22
                  : 1
              }
              isAnimationActive={false}
            />
          ))}
        </RechartsBarChart>
      </ResponsiveContainer>
    </div>
  )
}

/**
 * Shared zero-radius horizontal categorical bar chart styled with theme tokens.
 */
export function CategoryBarChart<Item extends CategoryBarItem>({
  ariaLabel,
  items,
  xMax,
  activeItem,
  onActiveChange,
  renderTooltip,
}: {
  ariaLabel: string
  items: readonly Item[]
  xMax: number
  activeItem: Pick<CategoryBarItem, 'key' | 'label'> | undefined
  onActiveChange: (key: string | null) => void
  renderTooltip: (item: Item) => ReactNode
}) {
  const safeMax = computeEvenAxisMax(xMax)
  const data = items.map((item) => ({
    ...item,
    fill: item.color,
  }))

  return (
    <div role="img" aria-label={ariaLabel} className="h-[176px] w-full">
      <ResponsiveContainer
        width="100%"
        height="100%"
        initialDimension={{ width: 520, height: 176 }}
      >
        <RechartsBarChart
          accessibilityLayer={false}
          layout="vertical"
          data={data}
          {...bandHover((index) =>
            onActiveChange(index === null ? null : (items[index]?.key ?? null)),
          )}
          margin={{ top: 4, right: 16, left: 0, bottom: 0 }}
          barCategoryGap={6}
        >
          <CartesianGrid
            horizontal={false}
            stroke="var(--border)"
            strokeDasharray="3 3"
          />
          <XAxis
            type="number"
            allowDecimals={false}
            domain={[0, safeMax]}
            ticks={[0, safeMax / 2, safeMax]}
            stroke="var(--border-strong)"
            tickLine={false}
            tick={{
              fill: 'var(--text-faint)',
              fontSize: 10,
              fontFamily: 'var(--font-mono)',
            }}
          />
          <YAxis
            type="category"
            dataKey="label"
            width={84}
            axisLine={false}
            tickLine={false}
            tick={{
              fill: 'var(--text-muted)',
              fontSize: 11,
              fontFamily: 'var(--font-sans)',
            }}
          />
          {activeItem && (
            <ReferenceArea
              y1={activeItem.label}
              y2={activeItem.label}
              {...bandStyle}
            />
          )}
          <Tooltip
            isAnimationActive={false}
            cursor={activeItem ? false : bandStyle}
            wrapperStyle={{ zIndex: 20, outline: 'none' }}
            content={({ active, payload }: TooltipContentProps) => {
              if (!active) return null
              const item = payload[0]?.payload as Item | undefined
              return item ? renderTooltip(item) : null
            }}
          />
          <Bar
            dataKey="value"
            barSize={12}
            isAnimationActive={false}
            shape={(props: BarShapeProps) => {
              const item = props.payload as Item | undefined
              const dimmed = activeItem && item?.key !== activeItem.key
              if (props.width <= 0 || props.height <= 0) return <g />
              return (
                <rect
                  data-category-bar={item?.key}
                  x={props.x}
                  y={props.y}
                  width={props.width}
                  height={props.height}
                  fill={props.fill ?? item?.color ?? 'var(--primary)'}
                  fillOpacity={dimmed ? 0.22 : 1}
                />
              )
            }}
          />
        </RechartsBarChart>
      </ResponsiveContainer>
    </div>
  )
}
