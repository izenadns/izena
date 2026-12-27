import type { StatusTone } from '@/components/feedback/status-tone'
import { serverConnectionStatus } from '@/features/servers/status'
import { formatAge, formatUTCTimestamp } from '@/lib/format/date'
import type {
  EnvironmentCensusRecords,
  EnvironmentCensusServer,
} from '@/lib/api/openapi.gen'

type ServerIssueBadge = {
  label: string
  tone: 'error' | 'warning' | 'muted'
}

type MetricsFreshness = {
  statusLabel: string
  fullTimestamp: string | undefined
  tone: Exclude<StatusTone, 'violet'>
}

type RecordTypeRow = {
  type: string
  count: number
  hiddenTypeCount?: number
}

const staleMetricsThresholdMs = 15 * 60_000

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
  const age = formatAge(collectedAt, now)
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
  if (server.degraded) {
    return { label: 'Degraded', tone: 'warning' }
  }
  if (server.refresh_failed) {
    return { label: 'Last refresh failed', tone: 'warning' }
  }
  if (server.inventory_state === 'pending' && server.record_count == null) {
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
  records: EnvironmentCensusRecords,
  maxRows = 9,
): { rows: RecordTypeRow[]; observedTotal: number } {
  const rows: RecordTypeRow[] = records.by_type.filter(({ count }) => count > 0)
  const observedTotal = rows.reduce((sum, item) => sum + item.count, 0)
  if (rows.length > maxRows) {
    const remainder = rows.splice(maxRows - 1)
    rows.push({
      type: 'OTHER',
      count: remainder.reduce((sum, item) => sum + item.count, 0),
      hiddenTypeCount: remainder.length,
    })
  }
  return { rows, observedTotal }
}

export function formatZoneKindLabel(key: string): string {
  const normalized = key.trim().toLowerCase()
  if (!normalized) return 'Unknown'
  return normalized.charAt(0).toUpperCase() + normalized.slice(1)
}
