import { describe, expect, it } from 'vite-plus/test'

import { isServerReadEligible, serverConnectionStatus } from './status'

describe('isServerReadEligible', () => {
  it('skips failed probes but still attempts unknown and passed servers', () => {
    expect(isServerReadEligible('failed')).toBe(false)
    expect(isServerReadEligible('passed')).toBe(true)
    expect(isServerReadEligible(null)).toBe(true)
  })
})

describe('serverConnectionStatus', () => {
  it('marks a reachable server with a failed member as degraded', () => {
    expect(serverConnectionStatus('passed', 'ok', true)).toEqual({
      label: 'Degraded',
      variant: 'warning',
    })
  })

  it('keeps failure visible when no endpoint is reachable', () => {
    expect(serverConnectionStatus('failed', 'unavailable', true)).toEqual({
      label: 'Unreachable',
      variant: 'error',
    })
  })

  it('distinguishes an unreachable endpoint from a bad credential or TLS error', () => {
    expect(serverConnectionStatus('failed', 'timeout').label).toBe(
      'Unreachable',
    )
    expect(
      serverConnectionStatus('failed', 'authentication_failed').label,
    ).toBe('Authentication failed')
    expect(serverConnectionStatus('failed', 'tls_failure').label).toBe(
      'TLS failure',
    )
  })

  it('falls back safely for unknown diagnostic codes', () => {
    expect(serverConnectionStatus('failed', 'new_probe_code')).toEqual({
      label: 'Connection failed',
      variant: 'error',
    })
  })
})
