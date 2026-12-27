import { describe, expect, it, vi } from 'vite-plus/test'

import type { AuditEvent } from './api'
import {
  auditActorLabel,
  auditErrorLabel,
  auditResourceLabel,
  auditStatusTone,
} from './display'

vi.mock('@/lib/product', () => ({
  product: {
    audit: {
      parentType: 'catalog',
      resourceDetails: ['entry_name'],
      errors: { invalid_entry: 'Entry rejected' },
    },
  },
}))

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
  it('applies configured labels before generic IDs and keeps the recorded error detail', () => {
    const parent = {
      ...event,
      resource_type: 'catalog',
      resource_id: targetId,
      parent_name: 'Primary',
      error_code: 'invalid_entry',
    }
    expect(auditResourceLabel(parent)).toBe('Primary')
    expect(auditErrorLabel(parent)).toBe('Entry rejected')
    const entry = {
      ...parent,
      resource_type: 'entry',
      item_id: 'opaque',
      details: { entry_name: 'Selected entry', error_detail: 'Missing value' },
    }
    expect(auditResourceLabel(entry)).toBe('Selected entry')
    expect(auditErrorLabel(entry)).toBe('Missing value')
  })

  it('uses the retained item name or ID before the containing parent name', () => {
    const item = {
      ...event,
      action: 'item.create',
      resource_type: 'item',
      parent_name: 'Primary',
      details: { item_id: 'opaque/item?part,one' },
    }
    expect(auditResourceLabel(item)).toBe('opaque/item?part,one')
    expect(
      auditResourceLabel({
        ...item,
        details: { ...item.details, item_name: 'Sample item' },
      }),
    ).toBe('Sample item')
  })

  it('uses the resource identifier instead of a containing parent name', () => {
    const contextual = {
      ...event,
      resource_id: targetId,
      parent_name: 'Containing parent',
    }
    expect(auditResourceLabel(contextual)).toBe(targetId)
    expect(
      auditResourceLabel({ ...contextual, resource_name: 'Explicit resource' }),
    ).toBe('Explicit resource')
  })
})
