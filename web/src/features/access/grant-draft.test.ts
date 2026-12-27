import { describe, expect, it } from 'vite-plus/test'
import {
  grantDraft,
  grantPayload,
  grantRoleOptions,
  validateGrantDraft,
} from './grant-draft'

describe('environment grants', () => {
  it('requires an identity and offers ownership only to owners', () => {
    expect(validateGrantDraft(grantDraft())).toBe('Choose a principal.')
    expect(
      validateGrantDraft({ ...grantDraft(), principal_id: 'user' }),
    ).toBeUndefined()
    expect(grantRoleOptions(false).map(({ value }) => value)).toEqual([
      'admin',
      'operator',
      'viewer',
    ])
    expect(grantRoleOptions(true).some(({ value }) => value === 'owner')).toBe(
      true,
    )
  })
})

const first = '11111111-1111-4111-8111-111111111111'
const second = '22222222-2222-4222-8222-222222222222'

describe('item-specific grant drafts', () => {
  it('preserves opaque IDs and distinct parents', () => {
    const value = {
      ...grantDraft(),
      principal_id: first,
      scope: 'selected_items' as const,
      targets: [
        {
          parent: { kind: 'fixture', id: first },
          item_id: 'opaque/item?part,one',
        },
        {
          parent: { kind: 'fixture', id: second },
          item_id: 'opaque/item?part,one',
        },
      ],
    }
    expect(validateGrantDraft(value)).toBeUndefined()
    expect(grantPayload(value)).toEqual({
      role: 'viewer',
      scope: 'selected_items',
      targets: [
        {
          parent: { kind: 'fixture', id: first },
          item_id: 'opaque/item?part,one',
        },
        {
          parent: { kind: 'fixture', id: second },
          item_id: 'opaque/item?part,one',
        },
      ],
    })
  })
  it('requires between 1 and 100 selected items', () => {
    const value = {
      ...grantDraft(),
      principal_id: first,
      scope: 'selected_items' as const,
      targets: Array.from({ length: 100 }, (_, index) => ({
        parent: { kind: 'fixture', id: first },
        item_id: `item-${index}`,
      })),
    }
    expect(validateGrantDraft(value)).toBeUndefined()
    expect(validateGrantDraft({ ...value, targets: [] })).toMatch(/1 and 100/)
    expect(
      validateGrantDraft({
        ...value,
        targets: [
          ...value.targets,
          { parent: { kind: 'fixture', id: first }, item_id: 'extra.' },
        ],
      }),
    ).toMatch(/1 and 100/)
  })
  it('omits hidden selected targets for environment-wide grants and requires owner scope', () => {
    const value = { ...grantDraft(), principal_id: first }
    expect(value.targets).toEqual([])
    expect(
      grantPayload({
        ...value,
        targets: [
          { parent: { kind: 'fixture', id: first }, item_id: 'hidden' },
        ],
      }),
    ).not.toHaveProperty('targets')
    expect(
      validateGrantDraft({ ...value, role: 'owner', scope: 'selected_items' }),
    ).toMatch(/Owners/)
  })
})
