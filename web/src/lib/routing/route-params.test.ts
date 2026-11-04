import { describe, expect, it } from 'vite-plus/test'

import { isUuid, parseUuidParam } from '@/lib/routing/route-params'

const environmentId = '11111111-1111-4111-8111-111111111111'
describe('routing helpers', () => {
  it('rejects malformed UUIDs before a resource route can load', () => {
    expect(isUuid(environmentId)).toBe(true)
    expect(isUuid('not-a-uuid')).toBe(false)
    expect(parseUuidParam('environmentId', { environmentId })).toEqual({
      environmentId,
    })
    expect(
      parseUuidParam('environmentId', { environmentId: 'not-a-uuid' }),
    ).toBe(false)
  })
})
