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
  it('keeps successful and untested states explicit', () => {
    expect(serverConnectionStatus('passed', 'ok')).toEqual({
      label: 'Reachable',
      variant: 'success',
    })
    expect(serverConnectionStatus(null, null)).toEqual({
      label: 'Not tested',
      variant: 'muted',
    })
  })

  it('does not call non-network failures unreachable', () => {
    expect(serverConnectionStatus('failed', 'authentication_failed')).toEqual({
      label: 'Authentication failed',
      variant: 'error',
    })
    expect(serverConnectionStatus('failed', 'unsupported')).toEqual({
      label: 'Unsupported',
      variant: 'error',
    })
    expect(serverConnectionStatus('failed', 'tls_failure')).toEqual({
      label: 'TLS failure',
      variant: 'error',
    })
    expect(serverConnectionStatus('failed', 'invalid_server')).toEqual({
      label: 'Invalid configuration',
      variant: 'error',
    })
  })

  it('uses unreachable only for endpoint availability failures', () => {
    expect(serverConnectionStatus('failed', 'timeout')).toEqual({
      label: 'Unreachable',
      variant: 'error',
    })
    expect(serverConnectionStatus('failed', 'unavailable')).toEqual({
      label: 'Unreachable',
      variant: 'error',
    })
  })

  it('falls back safely for unknown diagnostic codes', () => {
    expect(serverConnectionStatus('failed', null)).toEqual({
      label: 'Connection failed',
      variant: 'error',
    })
    expect(serverConnectionStatus('failed', 'new_probe_code')).toEqual({
      label: 'Connection failed',
      variant: 'error',
    })
  })
})
