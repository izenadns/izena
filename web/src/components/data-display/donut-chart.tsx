import type { ReactNode } from 'react'
import {
  Pie,
  PieChart,
  ResponsiveContainer,
  Sector,
  Tooltip,
  type PieSectorShapeProps,
  type TooltipContentProps,
} from 'recharts'

import { pointerTooltipStyle, trackTooltipPointer } from './chart-tooltip'

export type DonutChartSlice = {
  key: string
  label: string
  value: number
  color: string
}

/**
 * Shared zero-radius donut ring gauge with centered operational metric readout.
 */
export function DonutChart<Slice extends DonutChartSlice>({
  ariaLabel,
  slices,
  activeKey,
  onActiveChange,
  centerValue,
  centerCaption,
  renderTooltip,
}: {
  ariaLabel: string
  slices: readonly Slice[]
  activeKey: string | null
  onActiveChange: (key: string | null) => void
  centerValue: ReactNode
  centerCaption: ReactNode
  renderTooltip: (slice: Slice) => ReactNode
}) {
  const nonZero = slices.filter((slice) => slice.value > 0)
  const data = nonZero.map((slice) => ({
    ...slice,
    fill: slice.color,
  }))

  return (
    <div
      role="img"
      aria-label={ariaLabel}
      onPointerEnter={trackTooltipPointer}
      onPointerMove={trackTooltipPointer}
      className="relative h-[176px] w-full"
    >
      <ResponsiveContainer
        width="100%"
        height="100%"
        initialDimension={{ width: 240, height: 176 }}
      >
        <PieChart
          accessibilityLayer={false}
          margin={{ top: 4, right: 4, bottom: 4, left: 4 }}
        >
          {nonZero.length > 0 ? (
            <>
              <Pie
                data={data}
                dataKey="value"
                nameKey="label"
                cx="50%"
                cy="50%"
                innerRadius={46}
                outerRadius={63}
                startAngle={90}
                endAngle={-270}
                paddingAngle={nonZero.length > 1 ? 2 : 0}
                cornerRadius={0}
                rootTabIndex={-1}
                stroke="none"
                isAnimationActive={false}
                onMouseEnter={(_, index) =>
                  onActiveChange(nonZero[index]?.key ?? null)
                }
                onMouseLeave={() => onActiveChange(null)}
                shape={(props: PieSectorShapeProps) => {
                  const slice = props.payload as Slice | undefined
                  const selected = slice?.key === activeKey
                  const dimmed = activeKey !== null && !selected
                  return (
                    <Sector
                      cx={props.cx}
                      cy={props.cy}
                      innerRadius={props.innerRadius}
                      outerRadius={
                        selected ? props.outerRadius + 3 : props.outerRadius
                      }
                      startAngle={props.startAngle}
                      endAngle={props.endAngle}
                      fill={
                        props.fill ?? slice?.color ?? 'var(--border-strong)'
                      }
                      opacity={dimmed ? 0.35 : 1}
                    />
                  )
                }}
              />
              <Tooltip
                isAnimationActive={false}
                wrapperStyle={pointerTooltipStyle}
                content={({ active, payload }: TooltipContentProps) => {
                  if (!active) return null
                  const slice = payload[0]?.payload as Slice | undefined
                  return slice ? renderTooltip(slice) : null
                }}
              />
            </>
          ) : (
            <Pie
              data={[
                {
                  label: 'Empty',
                  value: 1,
                  fill: 'var(--surface-muted)',
                },
              ]}
              dataKey="value"
              cx="50%"
              cy="50%"
              innerRadius={46}
              outerRadius={63}
              stroke="var(--border)"
              strokeWidth={1}
              rootTabIndex={-1}
              isAnimationActive={false}
            />
          )}
        </PieChart>
      </ResponsiveContainer>

      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center px-2 text-center">
        <span className="font-display max-w-[76px] truncate text-[22px] leading-none font-semibold tracking-tight tabular-nums">
          {centerValue}
        </span>
        <span className="label mt-1.5 max-w-[76px] truncate">
          {centerCaption}
        </span>
      </div>
    </div>
  )
}
