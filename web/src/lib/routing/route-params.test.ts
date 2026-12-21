import { describe, expect, it } from 'vite-plus/test'

import { isUuid, parseUuidParam } from '@/lib/routing/route-params'

const resourceId = 'abcdef01-1111-4111-8111-111111111111'

describe('routing helpers', () => {
  it('rejects malformed UUIDs before a resource route can load', () => {
    expect(isUuid(resourceId)).toBe(true)
    expect(isUuid('not-a-uuid')).toBe(false)
    expect(
      parseUuidParam('resourceId', { resourceId: resourceId.toUpperCase() }),
    ).toEqual({ resourceId })
    expect(parseUuidParam('resourceId', { resourceId: 'not-a-uuid' })).toBe(
      false,
    )
    expect(parseUuidParam('resourceId', {})).toBe(false)
  })
})
