import {
  ChartLegend,
  formatChartShare,
  useChartHighlight,
} from '@/components/data-display/chart-legend'
import { ChartTooltip } from '@/components/data-display/chart-tooltip'
import { TreemapChart } from '@/components/data-display/treemap-chart'
import { DashboardSection } from '@/components/layout/dashboard-section'
import {
  recordCategoryLabels,
  rrCategory,
  rrColor,
} from '@/features/zones/record-types'
import type { EnvironmentCensusRecords } from '@/lib/api/openapi.gen'
import { groupRecordTypes } from '../census-summary'

export function RecordsByTypePanel({
  records,
  hasReadableServer,
}: {
  records: EnvironmentCensusRecords
  hasReadableServer: boolean
}) {
  const { rows, observedTotal } = groupRecordTypes(records)
  const { complete } = records
  const items = rows.map(({ type, count, hiddenTypeCount }) => {
    const label = hiddenTypeCount
      ? 'Other'
      : type === 'unknown'
        ? 'Unknown'
        : type
    return {
      key: hiddenTypeCount ? '__other__' : type,
      label,
      legendLabel: hiddenTypeCount ? `Other (${hiddenTypeCount})` : label,
      technical: !hiddenTypeCount && type !== 'unknown',
      value: count,
      color: hiddenTypeCount ? 'var(--record-unknown)' : rrColor(type),
      categoryLabel: hiddenTypeCount
        ? `${hiddenTypeCount} types`
        : recordCategoryLabels[rrCategory(type)],
      share: complete ? formatChartShare(count, observedTotal) : '—',
    }
  })

  const highlight = useChartHighlight(
    items.map((item) => ({ ...item, label: item.legendLabel })),
  )
  const emptyMessage =
    rows.length === 0
      ? complete
        ? 'No DNS records across configured zones.'
        : hasReadableServer
          ? 'Record counts are incomplete across configured zones.'
          : 'Record counts are unavailable until a connection can be read.'
      : undefined

  return (
    <DashboardSection
      title="Records by DNS type"
      emptyMessage={emptyMessage}
      onMouseLeave={highlight.clearPreviewKey}
    >
      {!complete ? (
        <p className="text-text-muted mb-2.5 text-[11.5px]">
          Partial coverage — environment shares are withheld until every zone
          can be read.
        </p>
      ) : null}
      <TreemapChart
        ariaLabel="Proportional treemap of DNS records by type"
        items={items}
        activeKey={highlight.activeKey}
        onActiveChange={highlight.setPreviewKey}
        renderTooltip={(item) => (
          <ChartTooltip
            header={item.label}
            headerTechnical={item.technical}
            meta={item.categoryLabel}
            rows={[{ ...item, label: 'Records' }]}
          />
        )}
      />
      <ChartLegend columns={3} highlight={highlight} />
    </DashboardSection>
  )
}
