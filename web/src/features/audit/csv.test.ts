import { describe, expect, it } from 'vite-plus/test'
import type { AuditEvent } from './api'
import { createAuditCsv } from './csv'

const event: AuditEvent = {
  id: '44444444-4444-4444-8444-444444444444',
  environment_id: '11111111-1111-4111-8111-111111111111',
  actor_kind: 'user',
  actor_id: '33333333-3333-4333-8333-333333333333',
  action: 'item.update',
  resource_type: 'item',
  resource_id: 'opaque',
  parent: { kind: 'fixture', id: '22222222-2222-4222-8222-222222222222' },
  item_id: 'opaque',
  status: 'succeeded',
  request_id: 'request-1',
  details: {},
  error_code: null,
  created_at: '2026-09-14T10:00:00Z',
  completed_at: '2026-09-14T10:00:01Z',
}

describe('audit spreadsheet export', () => {
  it('retains public credential IDs and the operation failure details', () => {
    const csv = createAuditCsv([
      {
        ...event,
        actor_name: 'Token operator',
        resource_name: 'Secret manager',
        error_code: 'operation_failed',
        details: {
          token_id: '55555555-5555-4555-8555-555555555555',
          credential_id: '66666666-6666-4666-8666-666666666666',
          error_detail: 'Group membership could not be updated',
        },
      },
    ])
    expect(csv).toContain('"Token operator"')
    expect(csv).toContain('"Secret manager"')
    expect(csv).toContain('token_id=55555555-5555-4555-8555-555555555555')
    expect(csv).toContain('credential_id=66666666-6666-4666-8666-666666666666')
    expect(csv).toContain('error_detail=Group membership could not be updated')
    expect(csv).not.toContain('operation failed')
  })

  it('uses immutable historical parent snapshots and retains IDs without a choice catalog', () => {
    expect(
      createAuditCsv([{ ...event, parent_name: 'Historical primary' }]),
    ).toContain('"Historical primary"')
    expect(
      createAuditCsv([
        {
          ...event,
          details: { parent_name: 'Detached primary' },
        },
      ]),
    ).toContain('"Detached primary"')
    expect(createAuditCsv([event])).toContain(`"${event.parent?.id}"`)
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

  it('protects resource and parent labels and keeps delimiters inside their cells', () => {
    const csv = createAuditCsv([
      {
        ...event,
        actor_name: 'Avery, "Reviewer"',
        resource_name: '=1+1',
        parent_name: '@SUM(1,2)',
      },
    ])
    expect(csv).toContain('"Avery, ""Reviewer"""')
    expect(csv).toContain('"\t=1+1"')
    expect(csv).toContain('"\t@SUM(1,2)"')
    expect(csv).toContain('"2026-09-14T10:00:00Z"')
  })
})
