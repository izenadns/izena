import { expect, it } from 'vite-plus/test'
import type { AuditEvent } from './api'
import { auditResourceLabel, auditErrorLabel } from './display'
import { createAuditCsv } from './csv'
it('prefers the retained RRset name to the opaque zone identifier', () => {
  const historical = {
    id: 'event',
    actor_kind: 'system' as const,
    request_id: 'request',
    created_at: '2026-01-01T00:00:00Z',
    status: 'succeeded' as const,
    action: 'rrset.replace',
    resource_type: 'rrset',
    parent_name: 'Primary PowerDNS',
    details: { rrset_name: 'www.example.test.', item_id: 'opaque-zone' },
  }
  expect(auditResourceLabel(historical)).toBe('www.example.test.')
})

it('uses a retained server label only for that server and preserves provider diagnostics in the export', () => {
  const event = {
    id: 'event',
    actor_kind: 'system',
    request_id: 'request',
    created_at: '2026-01-01T00:00:00Z',
    action: 'server.update',
    resource_type: 'server',
    status: 'failed',
    parent_name: 'Primary',
    error_code: 'dns_provider_validation',
    details: {},
  } satisfies AuditEvent
  expect(auditResourceLabel(event)).toBe('Primary')
  expect(auditErrorLabel(event)).toBe('The DNS provider rejected the request')
  const csv = createAuditCsv([
    {
      ...event,
      details: { error_detail: 'RRset token.example. has invalid content' },
    },
  ])
  expect(csv).toContain('error_detail=RRset token.example. has invalid content')
  expect(csv).not.toContain('The DNS provider rejected the request')
})
