import {
  ChartLegend,
  formatChartShare,
  useChartHighlight,
} from '@/components/data-display/chart-legend'
import { ChartTooltip } from '@/components/data-display/chart-tooltip'
import {
  DonutChart,
  type DonutChartSlice,
} from '@/components/data-display/donut-chart'
import {
  DashboardGrid,
  DashboardSection,
} from '@/components/layout/dashboard-section'
import type { EnvironmentInventory, EnvironmentCensusCount } from '../api'
import { formatZoneKindLabel } from '../census-summary'

const providerPalette = [
  'var(--primary)',
  'var(--record-service)',
  'var(--categorical-violet)',
  'var(--record-authority)',
  'var(--record-mail)',
  'var(--record-location)',
  'var(--record-metadata)',
]

const canonicalZoneKinds = [
  { key: 'primary', color: 'var(--primary)' },
  { key: 'secondary', color: 'var(--record-authority)' },
  { key: 'native', color: 'var(--categorical-violet)' },
] as const

const extraKindPalette = [
  'var(--record-service)',
  'var(--record-location)',
  'var(--record-metadata)',
]

function providerSlices(
  rows: EnvironmentCensusCount[],
  servers: EnvironmentInventory['servers'],
) {
  const names = new Map(
    servers.map((server) => [server.provider, server.provider_name]),
  )
  return rows.map(({ key, count }, index) => ({
    key,
    label: names.get(key) ?? key,
    value: count,
    color: providerPalette[index % providerPalette.length]!,
  }))
}

function kindSlices(rows: EnvironmentCensusCount[]) {
  const counts = new Map(rows.map(({ key, count }) => [key, count]))
  const kinds = canonicalZoneKinds.map(({ key, color }) => ({
    key,
    label: formatZoneKindLabel(key),
    color,
    value: counts.get(key) ?? 0,
  }))
  for (const { key } of canonicalZoneKinds) counts.delete(key)
  const extra = Array.from(counts, ([key, value], index) => ({
    key,
    label: formatZoneKindLabel(key),
    value,
    color:
      key === 'unknown'
        ? 'var(--border-strong)'
        : extraKindPalette[index % extraKindPalette.length]!,
  }))
  return [...kinds, ...extra]
}

function SegmentedRingSection({
  title,
  ariaLabel,
  slices,
  complete,
  center,
}: {
  title: string
  ariaLabel: string
  slices: readonly DonutChartSlice[]
  complete: boolean
  center?: { value: string; caption: string; withholdShare: boolean }
}) {
  const total = slices.reduce((sum, slice) => sum + slice.value, 0)
  const entries = slices.map((slice) => ({
    ...slice,
    indicator: slice.key === 'unknown' ? 'var(--text-faint)' : slice.color,
    share: complete ? formatChartShare(slice.value, total) : '—',
  }))
  const legend = entries.map(({ key, label, value, share, indicator }) => ({
    key,
    label,
    share,
    color: indicator,
    value: complete || value ? value : null,
  }))
  const highlight = useChartHighlight(legend)
  const { active } = highlight
  let centerValue = center?.value ?? (complete || total ? String(total) : '—')
  let centerCaption = center?.caption ?? (total === 1 ? 'Zone' : 'Zones')
  if (active && total > 0 && active.value !== null) {
    centerValue =
      complete && !center?.withholdShare ? active.share : String(active.value)
    centerCaption = active.label
  }
  return (
    <DashboardSection title={title} onMouseLeave={highlight.clearPreviewKey}>
      <DonutChart
        ariaLabel={ariaLabel}
        slices={entries}
        activeKey={highlight.activeKey}
        onActiveChange={highlight.setPreviewKey}
        centerValue={centerValue}
        centerCaption={centerCaption}
        renderTooltip={(slice) => (
          <ChartTooltip
            header={slice.label}
            rows={[{ ...slice, color: slice.indicator, label: 'Zones' }]}
          />
        )}
      />
      <span className="sr-only">
        {centerValue} {centerCaption}
      </span>
      {legend.length ? (
        <ChartLegend highlight={highlight} />
      ) : (
        <p className="text-text-muted mt-3 text-[12px]">
          {complete ? 'No zones configured.' : 'Zone counts unavailable.'}
        </p>
      )}
    </DashboardSection>
  )
}

export function ZonePosturePanel({
  zones,
  servers,
}: Pick<EnvironmentInventory, 'zones' | 'servers'>) {
  const {
    complete,
    dnssec: { signed, unsigned, unknown },
  } = zones
  const observedZones = signed + unsigned + unknown
  const knownSigning = complete && unknown === 0
  const signedValue = knownSigning
    ? formatChartShare(signed, observedZones)
    : complete || signed
      ? String(signed)
      : '—'

  return (
    <div className="bg-canvas flex min-w-0 flex-col">
      <DashboardGrid variant="triple">
        <SegmentedRingSection
          title="Zones by provider"
          ariaLabel="Zone distribution by DNS provider"
          slices={providerSlices(zones.by_provider, servers)}
          complete={complete}
        />
        <SegmentedRingSection
          title="Zone kinds"
          ariaLabel="Zone distribution by kind"
          slices={kindSlices(zones.by_kind)}
          complete={complete}
        />
        <SegmentedRingSection
          title="DNSSEC posture"
          ariaLabel="Zone distribution by DNSSEC signing state"
          slices={[
            {
              key: 'signed',
              label: 'Signed',
              value: signed,
              color: 'var(--success)',
            },
            {
              key: 'unsigned',
              label: 'Unsigned',
              value: unsigned,
              color: 'var(--warning)',
            },
            {
              key: 'unknown',
              label: 'Unknown',
              value: unknown,
              color: 'var(--border-strong)',
            },
          ]}
          complete={complete}
          center={{
            value: signedValue,
            caption: complete || observedZones > 0 ? 'Signed' : 'DNSSEC',
            withholdShare: !knownSigning,
          }}
        />
      </DashboardGrid>
      {!complete && observedZones > 0 ? (
        <p className="border-border text-text-muted px-page-gutter border-t py-2 text-[11.5px]">
          Partial zone coverage — shares and unread counts are withheld until
          all connections can be read.
        </p>
      ) : null}
    </div>
  )
}
