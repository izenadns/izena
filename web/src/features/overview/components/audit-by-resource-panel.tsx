import { CategoryBarChart } from '@/components/data-display/bar-chart'
import {
  ChartLegend,
  formatChartShare,
  useChartHighlight,
} from '@/components/data-display/chart-legend'
import { ChartTooltip } from '@/components/data-display/chart-tooltip'
import { DashboardSection } from '@/components/layout/dashboard-section'
import type { EnvironmentCensusCount } from '../api'

// Equal counts keep this order, including the zero-count categories.
const resources = [
  { key: 'records', label: 'Records', color: 'var(--primary)' },
  { key: 'zones', label: 'Zones', color: 'var(--record-authority)' },
  { key: 'dnssec', label: 'DNSSEC', color: 'var(--record-security)' },
  { key: 'servers', label: 'Servers', color: 'var(--record-service)' },
  { key: 'access', label: 'Access', color: 'var(--categorical-violet)' },
  { key: 'environment', label: 'Environment', color: 'var(--record-metadata)' },
  { key: 'other', label: 'Other', color: 'var(--record-unknown)' },
]

export function AuditByResourcePanel({
  byResource,
}: {
  byResource: readonly EnvironmentCensusCount[]
}) {
  const counts = new Map(resources.map(({ key }) => [key, 0]))
  let total = 0
  for (const { key, count } of byResource) {
    const normalized = key.trim().toLowerCase()
    const bucket = counts.has(normalized) ? normalized : 'other'
    counts.set(bucket, counts.get(bucket)! + count)
    total += count
  }
  const items = resources
    .map((resource) => {
      const value = counts.get(resource.key)!
      return { ...resource, value, share: formatChartShare(value, total) }
    })
    .filter(({ key, value }) => key !== 'other' || value > 0)
    .sort((a, b) => b.value - a.value)

  const highlight = useChartHighlight(items)
  return (
    <DashboardSection
      title="Administrative writes by resource"
      onMouseLeave={highlight.clearPreviewKey}
    >
      <CategoryBarChart
        ariaLabel="Administrative writes over the last 20 UTC days grouped by target resource"
        items={items}
        xMax={items[0]?.value ?? 0}
        activeItem={highlight.active}
        onActiveChange={highlight.setPreviewKey}
        renderTooltip={(item) => (
          <ChartTooltip
            header={item.label}
            rows={[{ ...item, label: 'Writes' }]}
          />
        )}
      />
      <ChartLegend columns={3} highlight={highlight} />
    </DashboardSection>
  )
}
