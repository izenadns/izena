import { describe, expect, it } from 'vite-plus/test'
import { grantDraft, grantPayload, validateGrantDraft } from './grant-draft'

const first = '11111111-1111-4111-8111-111111111111'
const second = '22222222-2222-4222-8222-222222222222'

describe('server-specific grant drafts', () => {
  it('starts a new grant without a phantom selected zone', () => {
    expect(grantDraft().zone_targets).toEqual([])
  })
  it('preserves opaque IDs and distinct servers', () => {
    const value = {
      ...grantDraft(),
      principal_id: first,
      scope: 'selected_zones' as const,
      zone_targets: [
        { server_id: first, zone_id: 'opaque/zone?part,one' },
        { server_id: second, zone_id: 'opaque/zone?part,one' },
      ],
    }
    expect(validateGrantDraft(value)).toBeUndefined()
    expect(grantPayload(value)).toEqual({
      role: 'viewer',
      scope: 'selected_zones',
      zone_targets: [
        { server_id: first, zone_id: 'opaque/zone?part,one' },
        { server_id: second, zone_id: 'opaque/zone?part,one' },
      ],
    })
  })
  it('requires a principal and between 1 and 100 selected zones', () => {
    expect(validateGrantDraft(grantDraft())).toBe('Choose a principal.')
    const value = {
      ...grantDraft(),
      principal_id: first,
      scope: 'selected_zones' as const,
      zone_targets: Array.from({ length: 100 }, (_, index) => ({
        server_id: first,
        zone_id: `zone-${index}.`,
      })),
    }
    expect(validateGrantDraft(value)).toBeUndefined()
    expect(validateGrantDraft({ ...value, zone_targets: [] })).toMatch(
      /1 and 100/,
    )
    expect(
      validateGrantDraft({
        ...value,
        zone_targets: [
          ...value.zone_targets,
          { server_id: first, zone_id: 'extra.' },
        ],
      }),
    ).toMatch(/1 and 100/)
  })
  it('omits hidden selected targets for all-zones grants and requires owner scope', () => {
    const value = { ...grantDraft(), principal_id: first }
    expect(validateGrantDraft(value)).toBeUndefined()
    expect(grantPayload(value)).not.toHaveProperty('zone_targets')
    expect(
      validateGrantDraft({ ...value, role: 'owner', scope: 'selected_zones' }),
    ).toMatch(/Owners/)
  })
})
