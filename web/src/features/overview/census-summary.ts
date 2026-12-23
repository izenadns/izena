import type { StatusTone } from '@/components/feedback/status-tone'
import {
  formatProbeAge,
  serverConnectionStatus,
} from '@/features/servers/status'
import { formatUTCTimestamp } from '@/lib/format/date'
import type { EnvironmentCensusRecords, EnvironmentCensusServer } from './api'

type ServerIssueBadge = {
  label: string
  tone: 'error' | 'warning' | 'muted'
}

type MetricsFreshness = {
  statusLabel: string
  fullTimestamp: string | undefined
  tone: Exclude<StatusTone, 'violet'>
}

export type RecordTypeRow = {
  type: string
  count: number
  isAggregate?: boolean
  hiddenTypeCount?: number
}

const staleMetricsThresholdMs = 15 * 60_000

const shortUTCDateFormatter = new Intl.DateTimeFormat('en-US', {
  month: 'short',
  day: 'numeric',
  timeZone: 'UTC',
})

export function formatShortUTCDate(isoDay: string): string {
  const parsed = new Date(`${isoDay}T00:00:00Z`)
  if (Number.isNaN(parsed.getTime())) return isoDay
  return shortUTCDateFormatter.format(parsed)
}

export function formatMetricsFreshness(
  collectedAt: string | null | undefined,
  now: number,
  pending: boolean,
): MetricsFreshness {
  if (!collectedAt) {
    return {
      statusLabel: 'Collecting metrics…',
      fullTimestamp: undefined,
      tone: 'muted',
    }
  }
  const age = formatProbeAge(collectedAt, now)
  const parsed = Date.parse(collectedAt)
  const isStale =
    !Number.isNaN(parsed) && now - parsed > staleMetricsThresholdMs
  const gathered = age ? `Metrics gathered ${age}` : 'Metrics gathered'
  return {
    statusLabel: pending ? `${gathered} · Refresh pending` : gathered,
    fullTimestamp: formatUTCTimestamp(collectedAt),
    tone: isStale ? 'warning' : pending ? 'muted' : 'success',
  }
}

const knownProviders: Record<string, string> = {
  'powerdns-authoritative': 'PowerDNS',
  powerdns: 'PowerDNS',
  cloudflare: 'Cloudflare',
  unknown: 'Unknown',
}

export function formatProviderLabel(provider: string): string {
  const normalized = provider.trim().toLowerCase()
  if (!normalized) return 'Unknown'
  const known = knownProviders[normalized]
  if (known) return known
  return normalized
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ')
}

export function deriveServerIssue(
  server: EnvironmentCensusServer,
): ServerIssueBadge | null {
  const probeStatus =
    server.test_status === 'passed' || server.test_status === 'failed'
      ? server.test_status
      : null
  const connection = serverConnectionStatus(probeStatus, server.test_code)

  if (server.test_status === 'failed') {
    return { label: connection.label, tone: 'error' }
  }
  if (server.refresh_failed) {
    return { label: 'Last refresh failed', tone: 'warning' }
  }
  if (server.inventory_state === 'pending') {
    return { label: 'Inventory pending', tone: 'muted' }
  }
  if (server.inventory_state === 'stale') {
    return { label: 'Inventory stale', tone: 'warning' }
  }
  if (!server.zones_read) {
    return server.test_status === 'passed' || server.incomplete
      ? { label: 'Zone list unavailable', tone: 'warning' }
      : { label: connection.label, tone: 'muted' }
  }
  if (server.incomplete) {
    return { label: 'Record count incomplete', tone: 'warning' }
  }
  return null
}

export function groupRecordTypes(
  records: EnvironmentCensusRecords | undefined,
  maxRows = 9,
): { rows: RecordTypeRow[]; observedTotal: number } {
  const byType = (records?.by_type ?? []).filter((item) => item.count > 0)
  const observedTotal = byType.reduce((sum, item) => sum + item.count, 0)
  if (byType.length === 0) {
    return { rows: [], observedTotal: 0 }
  }

  let rows: RecordTypeRow[]
  if (byType.length <= maxRows) {
    rows = byType.map((item) => ({ type: item.type, count: item.count }))
  } else {
    const visible = byType.slice(0, maxRows - 1)
    const remainder = byType.slice(maxRows - 1)
    const remainderCount = remainder.reduce((sum, item) => sum + item.count, 0)
    rows = [
      ...visible.map((item) => ({ type: item.type, count: item.count })),
      {
        type: 'OTHER',
        count: remainderCount,
        isAggregate: true,
        hiddenTypeCount: remainder.length,
      },
    ]
  }
  return { rows, observedTotal }
}

const knownZoneKinds: Record<string, string> = {
  native: 'Native',
  primary: 'Primary',
  secondary: 'Secondary',
  master: 'Master',
  slave: 'Slave',
  forwarded: 'Forwarded',
  consumer: 'Consumer',
  producer: 'Producer',
  unknown: 'Unknown',
}

export function formatZoneKindLabel(key: string): string {
  const normalized = key.trim().toLowerCase()
  if (!normalized) return 'Unknown'
  const known = knownZoneKinds[normalized]
  if (known) return known
  return normalized.charAt(0).toUpperCase() + normalized.slice(1)
}
