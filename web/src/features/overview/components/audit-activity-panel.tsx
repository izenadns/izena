import { BarChart } from '@/components/data-display/bar-chart'
import {
  ChartLegend,
  formatChartShare,
  useChartHighlight,
} from '@/components/data-display/chart-legend'
import { ChartTooltip } from '@/components/data-display/chart-tooltip'
import { DashboardSection } from '@/components/layout/dashboard-section'
import { useNow } from '@/hooks/use-now'
import type { EnvironmentCensusAuditDay } from '../api'
import { formatShortUTCDate } from '@/lib/format/date'

const outcomes = [
  { key: 'succeeded', label: 'Succeeded', color: 'var(--primary)' },
  { key: 'started', label: 'Unconfirmed', color: 'var(--warning)' },
  { key: 'failed', label: 'Failed', color: 'var(--error)' },
] as const

function writeBreakdown(counts: Omit<EnvironmentCensusAuditDay, 'day'>) {
  return outcomes
    .filter(({ key }) => key !== 'started' || counts.started > 0)
    .map((outcome) => ({
      ...outcome,
      value: counts[outcome.key],
      share: formatChartShare(counts[outcome.key], counts.total),
    }))
}

export function AuditActivityPanel({
  days,
}: {
  days: readonly EnvironmentCensusAuditDay[]
}) {
  const todayUTC = new Date(useNow(60_000)).toISOString().slice(0, 10)
  const totals = { succeeded: 0, started: 0, failed: 0, total: 0 }
  let max = 0
  for (const day of days) {
    for (const { key } of outcomes) totals[key] += day[key]
    totals.total += day.total
    max = Math.max(max, day.total)
  }
  const series = writeBreakdown(totals)
  const highlight = useChartHighlight(series)
  const middle = Math.floor((days.length - 1) / 2)
  const ticks = days
    .filter(
      (_, index) =>
        index === 0 || index === middle || index === days.length - 1,
    )
    .map(({ day }) => day)

  return (
    <DashboardSection
      title="Administrative writes"
      onMouseLeave={highlight.clearPreviewKey}
    >
      <BarChart
        ariaLabel="Daily administrative writes over the last 20 UTC days"
        data={days}
        xKey="day"
        xTicks={ticks}
        formatXTick={(value) =>
          value === todayUTC ? 'TODAY' : formatShortUTCDate(value).toUpperCase()
        }
        yMax={max}
        series={series}
        activeSeries={highlight.active?.key ?? null}
        renderTooltip={(day) => (
          <ChartTooltip
            header={formatShortUTCDate(day.day)}
            meta={`${day.day} UTC`}
            metaTechnical
            rows={writeBreakdown(day)}
          />
        )}
      />
      <p className="sr-only">
        20-day total: {totals.total} administrative{' '}
        {totals.total === 1 ? 'write' : 'writes'} ({totals.succeeded} succeeded,{' '}
        {totals.failed} failed
        {totals.started > 0 ? `, ${totals.started} unconfirmed` : ''}).
      </p>
      <ChartLegend columns={totals.started > 0 ? 3 : 2} highlight={highlight} />
    </DashboardSection>
  )
}
