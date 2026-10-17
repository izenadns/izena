import { describe, expect, it } from 'vite-plus/test'

import type { AuditEvent } from './api'
import { auditActorLabel, auditResourceLabel, auditStatusTone } from './display'

const actorId = '11111111-1111-4111-8111-111111111111'
const targetId = '22222222-2222-4222-8222-222222222222'
const event = {
  id: '33333333-3333-4333-8333-333333333333',
  actor_kind: 'user',
  actor_id: actorId,
  action: 'user.create',
  resource_type: 'user',
  status: 'succeeded',
  request_id: 'display-test',
  created_at: '2026-01-01T00:00:00Z',
  details: {},
} satisfies AuditEvent

describe('audit result status palette', () => {
  it('uses the shared success color and preserves warning and failure meaning', () => {
    expect(auditStatusTone('succeeded')).toBe('success')
    expect(auditStatusTone('started')).toBe('warning')
    expect(auditStatusTone('failed')).toBe('error')
  })
})

describe('historical audit actor labels', () => {
  it('never attributes the affected user to a different actor', () => {
    expect(
      auditActorLabel({
        ...event,
        user_id: targetId,
        user_name: 'Affected user',
        user_email: 'target@example.test',
        details: {
          user_id: targetId,
          user_name: 'Affected user',
          user_email: 'target@example.test',
        },
      }),
    ).toBe(actorId)
  })

  it('uses explicit actor metadata before affected-resource metadata', () => {
    expect(
      auditActorLabel({
        ...event,
        actor_email: 'actor@example.test',
        user_id: targetId,
        user_name: 'Affected user',
      }),
    ).toBe('actor@example.test')
  })

  it('identifies system activity even when the affected account has a name', () => {
    expect(
      auditActorLabel({
        ...event,
        actor_kind: 'system',
        actor_id: null,
        details: {
          service_account_id: targetId,
          service_account_name: 'Affected account',
        },
      }),
    ).toBe('System')
  })
})

describe('historical audit resource labels', () => {
  it('uses retained zone names before the containing server name', () => {
    expect(
      auditResourceLabel({
        ...event,
        action: 'zone.create',
        resource_type: 'zone',
        server_name: 'Primary PowerDNS',
        details: { zone_name: 'example.test.', zone_id: 'opaque-zone' },
      }),
    ).toBe('example.test.')
  })

  it('uses retained RRset and opaque zone targets when top-level fields are absent', () => {
    const historical = {
      ...event,
      action: 'rrset.replace',
      resource_type: 'rrset',
      server_name: 'Primary PowerDNS',
      details: { rrset_name: 'www.example.test.', zone_id: 'opaque-zone' },
    }
    expect(auditResourceLabel(historical)).toBe('www.example.test.')
    expect(
      auditResourceLabel({
        ...historical,
        details: { zone_id: 'opaque-zone' },
      }),
    ).toBe('opaque-zone')
  })

  it('uses the server name only when the resource is that server', () => {
    const contextual = {
      ...event,
      resource_id: targetId,
      server_name: 'Containing server',
    }
    expect(auditResourceLabel(contextual)).toBe(targetId)
    expect(auditResourceLabel({ ...contextual, resource_type: 'server' })).toBe(
      'Containing server',
    )
    expect(
      auditResourceLabel({ ...contextual, resource_name: 'Explicit resource' }),
    ).toBe('Explicit resource')
  })
})
