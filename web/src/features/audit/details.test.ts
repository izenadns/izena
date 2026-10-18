import { describe, expect, it } from 'vite-plus/test'

import { formatAuditDetails } from './details'

describe('formatAuditDetails', () => {
  it('renders bounded key/value context instead of only detail keys', () => {
    expect(formatAuditDetails({ enabled: 'true', zone_kind: 'native' })).toBe(
      'enabled=true, zone_kind=native',
    )
  })

  it('preserves public credential references and names without truncating details', () => {
    const result = formatAuditDetails({
      token_id: '11111111-1111-4111-8111-111111111111',
      credential_id: '22222222-2222-4222-8222-222222222222',
      resource_name: 'Secret token operations',
      error_detail: 'PowerDNS rejected ' + 'x'.repeat(300),
    })

    expect(result).toContain('token_id=11111111-1111-4111-8111-111111111111')
    expect(result).toContain(
      'credential_id=22222222-2222-4222-8222-222222222222',
    )
    expect(result).toContain('resource_name=Secret token operations')
    expect(result).toContain(
      `error_detail=PowerDNS rejected ${'x'.repeat(300)}`,
    )
  })

  it('reports empty details explicitly', () => {
    expect(formatAuditDetails({})).toBe('No additional details')
  })
})
