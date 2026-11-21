import { describe, expect, it } from 'vite-plus/test'
import type { AuditEvent } from './api'
import { createAuditCsv } from './csv'

const event: AuditEvent = {
  id: '44444444-4444-4444-8444-444444444444',
  environment_id: '11111111-1111-4111-8111-111111111111',
  actor_kind: 'user',
  actor_id: '33333333-3333-4333-8333-333333333333',
  action: 'zone.update',
  resource_type: 'zone',
  resource_id: 'example.test.',
  server_id: '22222222-2222-4222-8222-222222222222',
  zone_id: 'example.test.',
  rrset_name: null,
  rrset_type: null,
  status: 'succeeded',
  request_id: 'request-1',
  details: {},
  error_code: null,
  created_at: '2026-09-14T10:00:00Z',
  completed_at: '2026-09-14T10:00:01Z',
}

describe('audit spreadsheet export', () => {
  it('retains public credential IDs and the PowerDNS rejection reason', () => {
    const csv = createAuditCsv([
      {
        ...event,
        actor_name: 'Token operator',
        resource_name: 'Secret DNS',
        error_code: 'dns_provider_validation',
        details: {
          token_id: '55555555-5555-4555-8555-555555555555',
          credential_id: '66666666-6666-4666-8666-666666666666',
          error_detail: 'RRset token.example. has invalid content',
        },
      },
    ])
    expect(csv).toContain('"Token operator"')
    expect(csv).toContain('"Secret DNS"')
    expect(csv).toContain('token_id=55555555-5555-4555-8555-555555555555')
    expect(csv).toContain('credential_id=66666666-6666-4666-8666-666666666666')
    expect(csv).toContain(
      'error_detail=RRset token.example. has invalid content',
    )
    expect(csv).not.toContain('The DNS provider rejected the request')
  })

  it('uses immutable historical server snapshots and retains IDs without a choice catalog', () => {
    expect(
      createAuditCsv([{ ...event, server_name: 'Historical primary' }]),
    ).toContain('"Historical primary"')
    expect(
      createAuditCsv([
        {
          ...event,
          server_name: 'Detached primary',
          details: { server_name: 'Detached primary' },
        },
      ]),
    ).toContain('"Detached primary"')
    expect(createAuditCsv([event])).toContain(`"${event.server_id}"`)
  })

  it.each([
    '=1+1',
    '+1',
    '-1',
    '@SUM(1,2)',
    '  =1',
    '\t=1',
    '\r=1',
    '\n=1',
    '\u0000=1',
    '＝1+1',
    '＋1',
    '－1',
    '＠SUM(1)',
  ])('exports formula-like actor text as a literal cell: %j', (actor_name) => {
    const csv = createAuditCsv([{ ...event, actor_name }])
    expect(csv).toContain(`"\t${actor_name}"`)
  })

  it('protects resource and server labels and keeps delimiters inside their cells', () => {
    const csv = createAuditCsv([
      {
        ...event,
        actor_name: 'Avery, "Reviewer"',
        resource_name: '=1+1',
        server_name: '@SUM(1,2)',
      },
    ])
    expect(csv).toContain('"Avery, ""Reviewer"""')
    expect(csv).toContain('"\t=1+1"')
    expect(csv).toContain('"\t@SUM(1,2)"')
    expect(csv).toContain('"2026-09-14T10:00:00Z"')
  })
})
