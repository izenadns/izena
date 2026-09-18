import { describe, expect, it } from 'vite-plus/test'

import {
  grantDraftsFromToken,
  newGrantDraft,
  personalTokenGrants,
  validatePersonalTokenDraft,
  validateTokenPermissions,
} from './personal-token-draft'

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
        { environment_id: 'env-2', role: 'operator', server_id: 'server-2' },
        {
          environment_id: 'env-3',
          role: 'admin',
          server_id: 'server-3',
          zone_id: 'example.test.',
        },
      ],
    })
    expect(restored.allAccess).toBe(false)
    expect(restored.grants.map(({ scope }) => scope)).toEqual([
      'environment',
      'servers',
      'zones',
    ])
    expect(restored.grants[1]?.selectedServers).toEqual(['server-2'])
    expect(restored.grants[2]?.selectedTargets).toEqual([
      JSON.stringify(['server-3', 'example.test.']),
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

  it.each(['servers', 'zones'] as const)(
    'restores a saved multi-selection as one %s editor',
    (scope) => {
      const draft = {
        ...newGrantDraft(),
        environmentId: 'production',
        role: 'operator' as const,
        scope,
        selectedServers: Array.from({ length: 100 }, (_, i) => `server-${i}`),
        selectedTargets: Array.from({ length: 100 }, (_, i) =>
          JSON.stringify([`server-${i % 2}`, `zone-${i}.example.`]),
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
        server_id: 'primary',
        zone_id: 'same.example.',
      },
      { environment_id: 'production', role: 'viewer' as const },
      {
        environment_id: 'production',
        role: 'operator' as const,
        server_id: 'primary',
        zone_id: 'same.example.',
      },
      {
        environment_id: 'production',
        role: 'viewer' as const,
        server_id: 'secondary',
        zone_id: 'same.example.',
      },
      {
        environment_id: 'production',
        role: 'viewer' as const,
        server_id: 'primary',
      },
      {
        environment_id: 'missing',
        role: 'viewer' as const,
        server_id: 'missing-server',
        zone_id: 'opaque/zone?one,two',
      },
      {
        environment_id: 'production',
        role: 'viewer' as const,
        server_id: 'secondary',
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
      JSON.stringify(['primary', 'same.example.']),
      JSON.stringify(['secondary', 'same.example.']),
    ])
    expect(validateTokenPermissions(restored)).toBeUndefined()
  })

  it.each([
    { environment_id: 'production', role: 'viewer' as const },
    {
      environment_id: 'production',
      role: 'viewer' as const,
      server_id: 'primary',
    },
    {
      environment_id: 'production',
      role: 'viewer' as const,
      server_id: 'primary',
      zone_id: 'same.example.',
    },
  ])(
    'preserves duplicate permission validation for $server_id $zone_id',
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

  it('creates separate environment and selected-zone grants', () => {
    const zoneTarget = JSON.stringify(['server-id', 'example.test'])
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
          scope: 'servers',
          selectedServers: ['server-id'],
        },
        {
          ...newGrantDraft(),
          environmentId: 'production',
          role: 'admin',
          scope: 'zones',
          selectedTargets: [zoneTarget],
        },
      ]),
    ).toEqual([
      { environment_id: 'development', role: 'viewer' },
      {
        environment_id: 'production',
        role: 'operator',
        server_id: 'server-id',
      },
      {
        environment_id: 'production',
        role: 'admin',
        server_id: 'server-id',
        zone_id: 'example.test',
      },
    ])
  })

  it('rejects incomplete and duplicate grants', () => {
    expect(
      validatePersonalTokenDraft({
        name: 'automation',
        allAccess: false,
        grants: [newGrantDraft()],
      }),
    ).toMatch(/Choose an environment/)
    const zoneTarget = JSON.stringify(['server-id', 'example.test'])
    const grant = {
      ...newGrantDraft(),
      environmentId: 'production',
      scope: 'zones' as const,
      selectedTargets: [zoneTarget],
    }
    expect(
      validatePersonalTokenDraft({
        name: 'automation',
        allAccess: false,
        grants: [grant, { ...grant, key: 'another-row' }],
      }),
    ).toMatch(/duplicate/)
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
    expect(
      validatePersonalTokenDraft({ name: '', allAccess: true, grants: [] }),
    ).toMatch(/token name/)
  })
})
