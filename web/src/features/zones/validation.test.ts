import { describe, expect, it } from 'vite-plus/test'

import { validateZoneNameservers } from './validation'

describe('zone validation', () => {
  it('requires a master address for secondary zones', () => {
    expect(validateZoneNameservers('secondary', '   ')).toBe(
      'Enter at least one master address for a secondary zone.',
    )
  })

  it('allows nameservers to remain empty for native and primary zones', () => {
    expect(validateZoneNameservers('native', '')).toBeUndefined()
    expect(validateZoneNameservers('primary', '')).toBeUndefined()
  })

  it('accepts whitespace-separated master addresses', () => {
    expect(validateZoneNameservers('secondary', '192.0.2.53')).toBeUndefined()
  })
})
