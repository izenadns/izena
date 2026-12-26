import { formatDateTime } from '@/lib/format/date'
import type { Server } from './api'

type ServerConnectionStatus = {
  label: string
  variant: 'muted' | 'success' | 'error' | 'warning'
}

const relativeProbeTime = new Intl.RelativeTimeFormat('en', { style: 'short' })

export function formatProbeDate(value: string | null | undefined): string {
  if (!value) return 'Never'
  return Number.isNaN(Date.parse(value)) ? 'Unknown' : formatDateTime(value)
}

export function formatProbeAge(
  value: string | null | undefined,
  now: number,
): string | undefined {
  if (!value) return undefined
  const timestamp = Date.parse(value)
  if (Number.isNaN(timestamp)) return undefined

  const minutes = Math.floor((now - timestamp) / 60_000)
  if (minutes < 1) return 'just now'
  if (minutes < 60) return relativeProbeTime.format(-minutes, 'minute')
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return relativeProbeTime.format(-hours, 'hour')
  return relativeProbeTime.format(-Math.floor(hours / 24), 'day')
}

/**
 * A failed probe means the server did not provide a usable connection. Keep
 * the last result as a cheap read gate until a later probe or explicit test
 * succeeds; an untested server is still eligible for its first read.
 */
export function isServerReadEligible(
  status: Server['last_test_status'],
): boolean {
  return status !== 'failed'
}

/**
 * Convert persisted probe diagnostics into operator-facing status text.
 * Reachability is reserved for failures that indicate the endpoint could not
 * be reached; credential, TLS, protocol, and configuration failures get a
 * label that points toward the actual remediation.
 */
export function serverConnectionStatus(
  status: Server['last_test_status'],
  code: Server['last_test_code'],
  degraded = false,
): ServerConnectionStatus {
  if (degraded && status === 'passed')
    return { label: 'Degraded', variant: 'warning' }
  if (status === 'passed') return { label: 'Reachable', variant: 'success' }
  if (status !== 'failed') return { label: 'Not tested', variant: 'muted' }

  switch (code) {
    case 'storage_mismatch':
      return { label: 'Storage mismatch', variant: 'error' }
    case 'validation_pending':
      return { label: 'Validation pending', variant: 'warning' }
    case 'authentication_failed':
      return { label: 'Authentication failed', variant: 'error' }
    case 'unsupported':
      return { label: 'Unsupported', variant: 'error' }
    case 'malformed_response':
      return { label: 'Malformed response', variant: 'error' }
    case 'tls_failure':
      return { label: 'TLS failure', variant: 'error' }
    case 'invalid_server':
      return { label: 'Invalid configuration', variant: 'error' }
    case 'timeout':
    case 'unavailable':
      return { label: 'Unreachable', variant: 'error' }
    default:
      return { label: 'Connection failed', variant: 'error' }
  }
}
