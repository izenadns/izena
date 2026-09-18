import type { Server } from './api'

type ServerConnectionStatus = {
  label: string
  variant: 'muted' | 'success' | 'error'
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
): ServerConnectionStatus {
  if (status === 'passed') return { label: 'Reachable', variant: 'success' }
  if (status !== 'failed') return { label: 'Not tested', variant: 'muted' }

  switch (code) {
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
