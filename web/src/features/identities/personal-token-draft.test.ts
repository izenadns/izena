import { describe, expect, it } from 'vite-plus/test'

import {
  grantDraftsFromToken,
  newGrantDraft,
  personalTokenGrants,
  validateTokenPermissions,
} from './personal-token-draft'

const parent = (id: string) => ({ kind: 'fixture', id })
const target = (id: string, item_id: string) => ({
  parent: parent(id),
  item_id,
})

describe('personal token permission drafts', () => {
  it('uses an empty grant list for all current permissions', () => {
    expect(personalTokenGrants(true, [newGrantDraft()])).toEqual([])
  })

  it('restores saved token grants into editable scopes', () => {
    const restored = grantDraftsFromToken({
      id: 'token',
      user_id: 'user',
      name: 'automation',
      created_at: '2026-01-01T00:00:00Z',
      status: 'active',
      grants: [
        { environment_id: 'env-1', role: 'viewer' },
        {
          environment_id: 'env-2',
          role: 'operator',
          parent: parent('parent-2'),
        },
        {
          environment_id: 'env-3',
          role: 'admin',
          parent: parent('parent-3'),
          item_id: 'item:central/4',
        },
      ],
    })
    expect(restored.allAccess).toBe(false)
    expect(restored.grants.map(({ scope }) => scope)).toEqual([
      'environment',
      'parents',
      'items',
    ])
    expect(restored.grants[1]?.selectedParents).toEqual([parent('parent-2')])
    expect(restored.grants[2]?.selectedTargets).toEqual([
      target('parent-3', 'item:central/4'),
    ])
  })

  it('restores an empty grant list as inherited access', () => {
    expect(
      grantDraftsFromToken({
        id: 'token',
        user_id: 'user',
        name: 'automation',
        created_at: '2026-01-01T00:00:00Z',
        status: 'active',
        grants: [],
      }),
    ).toEqual({ allAccess: true, grants: [] })
  })

  it.each(['parents', 'items'] as const)(
    'restores a saved multi-selection as one %s editor',
    (scope) => {
      const draft = {
        ...newGrantDraft(),
        environmentId: 'production',
        role: 'operator' as const,
        scope,
        selectedParents: Array.from({ length: 100 }, (_, i) =>
          parent(`parent-${i}`),
        ),
        selectedTargets: Array.from({ length: 100 }, (_, i) =>
          target(`parent-${i % 2}`, `item-${i}`),
        ),
      }
      const grants = personalTokenGrants(false, [draft])
      const restored = grantDraftsFromToken({
        id: 'token',
        user_id: 'user',
        name: 'automation',
        created_at: '2026-01-01T00:00:00Z',
        status: 'active',
        grants,
      })
      expect(restored.grants).toHaveLength(1)
      expect(personalTokenGrants(false, restored.grants)).toEqual(grants)
    },
  )

  it('keeps mixed environments, roles, scopes and exact targets when regrouping', () => {
    const grants = [
      {
        environment_id: 'production',
        role: 'viewer' as const,
        parent: parent('primary'),
        item_id: 'shared/identifier',
      },
      { environment_id: 'production', role: 'viewer' as const },
      {
        environment_id: 'production',
        role: 'operator' as const,
        parent: parent('primary'),
        item_id: 'shared/identifier',
      },
      {
        environment_id: 'production',
        role: 'viewer' as const,
        parent: parent('secondary'),
        item_id: 'shared/identifier',
      },
      {
        environment_id: 'production',
        role: 'viewer' as const,
        parent: parent('primary'),
      },
      {
        environment_id: 'missing',
        role: 'viewer' as const,
        parent: parent('missing-parent'),
        item_id: 'opaque/item?one,two',
      },
      {
        environment_id: 'production',
        role: 'viewer' as const,
        parent: parent('secondary'),
      },
    ]
    const restored = grantDraftsFromToken({
      id: 'token',
      user_id: 'user',
      name: 'automation',
      created_at: '2026-01-01T00:00:00Z',
      status: 'active',
      grants,
    })
    expect(restored.grants).toHaveLength(5)
    expect(personalTokenGrants(false, restored.grants)).toHaveLength(
      grants.length,
    )
    expect(personalTokenGrants(false, restored.grants)).toEqual(
      expect.arrayContaining(grants),
    )
    expect(restored.grants[0]?.selectedTargets).toEqual([
      target('primary', 'shared/identifier'),
      target('secondary', 'shared/identifier'),
    ])
    expect(validateTokenPermissions(restored)).toBeUndefined()
  })

  it.each([
    { environment_id: 'production', role: 'viewer' as const },
    {
      environment_id: 'production',
      role: 'viewer' as const,
      parent: parent('primary'),
    },
    {
      environment_id: 'production',
      role: 'viewer' as const,
      parent: parent('primary'),
      item_id: 'shared/identifier',
    },
  ])(
    'preserves duplicate permission validation for $parent $item_id',
    (grant) => {
      const restored = grantDraftsFromToken({
        id: 'token',
        user_id: 'user',
        name: 'automation',
        created_at: '2026-01-01T00:00:00Z',
        status: 'active',
        grants: [grant, grant],
      })
      expect(personalTokenGrants(false, restored.grants)).toHaveLength(2)
      expect(validateTokenPermissions(restored)).toMatch(/duplicate/)
    },
  )

  it('creates separate environment and selected-item grants', () => {
    const itemTarget = target('parent-id', 'item:central/5')
    expect(
      personalTokenGrants(false, [
        {
          ...newGrantDraft(),
          environmentId: 'development',
          role: 'viewer',
        },
        {
          ...newGrantDraft(),
          environmentId: 'production',
          role: 'operator',
          scope: 'parents',
          selectedParents: [parent('parent-id')],
        },
        {
          ...newGrantDraft(),
          environmentId: 'production',
          role: 'admin',
          scope: 'items',
          selectedTargets: [itemTarget],
        },
      ]),
    ).toEqual([
      { environment_id: 'development', role: 'viewer' },
      {
        environment_id: 'production',
        role: 'operator',
        parent: parent('parent-id'),
      },
      {
        environment_id: 'production',
        role: 'admin',
        parent: parent('parent-id'),
        item_id: 'item:central/5',
      },
    ])
  })

  it('rejects incomplete grants', () => {
    expect(
      validateTokenPermissions({
        allAccess: false,
        grants: [newGrantDraft()],
      }),
    ).toMatch(/Choose an environment/)
    for (const scope of ['items', 'parents'] as const) {
      expect(
        validateTokenPermissions({
          allAccess: false,
          grants: [{ ...newGrantDraft(), environmentId: 'production', scope }],
        }),
      ).toMatch(/complete each permission grant/)
    }
  })
  it('validates permission editing without inventing a token name', () => {
    expect(
      validateTokenPermissions({ allAccess: true, grants: [] }),
    ).toBeUndefined()
    expect(validateTokenPermissions({ allAccess: false, grants: [] })).toMatch(
      /Add a permission/,
    )
    expect(
      validateTokenPermissions({
        allAccess: false,
        grants: [{ ...newGrantDraft(), environmentId: 'production' }],
      }),
    ).toBeUndefined()
  })
})
