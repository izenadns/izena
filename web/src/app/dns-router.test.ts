// @vitest-environment jsdom
import { expect, it } from 'vite-plus/test'
import { parseDnsSearch } from '@/features/zones/search'
import { getRouter } from '@/app/router'
const environmentId = '11111111-1111-4111-8111-111111111111'

const serverId = '22222222-2222-4222-8222-222222222222'

it('builds typed environment, server and zone transitions', () => {
  const router = getRouter()

  expect(
    router.buildLocation({
      to: '/environments/$environmentId/zones',
      params: { environmentId },
      search: { server: serverId, zone: 'opaque/zone?one,two' },
    }).href,
  ).toBe(
    `/environments/${environmentId}/zones?server=${serverId}&zone=opaque%2Fzone%3Fone%2Ctwo`,
  )
})

it('keeps opaque DNS selection separate from the sidebar and record filters', () => {
  expect(
    parseDnsSearch({
      server: 'server-id',
      zone: 'opaque/zone?one,two',
      zoneQ: 'example',
      kind: 'primary',
      q: 'www',
      type: 'A',
      state: 'enabled',
      sort: '-ttl,name,type',
    }),
  ).toMatchObject({
    server: 'server-id',
    zone: 'opaque/zone?one,two',
    zoneQ: 'example',
    kind: 'primary',
    q: 'www',
    type: 'A',
    state: 'enabled',
    sort: '-ttl,name,type',
  })
})
