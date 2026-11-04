// @vitest-environment jsdom
import { parseAccessSearch } from '@/features/access/search'
import { parseIdentitySearch } from '@/features/identities/identity-search'
import { parseDnsSearch } from '@/features/zones/search'
import { parseSortingSearch } from '@/lib/routing/table-search'
import { createMemoryHistory } from '@tanstack/react-router'

import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { getRouter } from '@/app/router'

const environmentId = '11111111-1111-4111-8111-111111111111'

const serverId = '22222222-2222-4222-8222-222222222222'

afterEach(() => vi.restoreAllMocks())

describe('frontend route contracts', () => {
  it('checks sessions for product routes and leaves the session-ended route standalone', async () => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(
        Response.json({ password_change_required: false, csrf_token: 'csrf' }),
      )
    const product = getRouter()
    product.update({
      ...product.options,
      history: createMemoryHistory({ initialEntries: ['/tokens'] }),
    })
    await product.load()
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(product.state.matches.at(-1)).toMatchObject({
      routeId: '/tokens',
      status: 'success',
    })

    fetch.mockClear()
    const ended = getRouter()
    ended.update({
      ...ended.options,
      history: createMemoryHistory({ initialEntries: ['/session/ended'] }),
    })
    await ended.load()
    expect(fetch).not.toHaveBeenCalled()
    expect(ended.state.matches.at(-1)).toMatchObject({
      routeId: '/session/ended',
      status: 'success',
    })
  })

  it('allows a gated session to reach the password-change page without reentering the product guard', async () => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValue(
        Response.json({ password_change_required: true, csrf_token: 'csrf' }),
      )
    const router = getRouter()
    router.update({
      ...router.options,
      history: createMemoryHistory({
        initialEntries: ['/session/password-change'],
      }),
    })
    await router.load()
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(router.state.matches.at(-1)).toMatchObject({
      routeId: '/session/password-change',
      status: 'success',
    })
  })

  it('builds typed auth, environment, server and zone transitions', () => {
    const router = getRouter()

    expect(
      router.buildLocation({
        to: '/session/ended',
        search: { redirect: '/' },
      }).pathname,
    ).toBe('/session/ended')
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
})

describe('list search contracts', () => {
  it('accepts supported list views and discards unsupported choices', () => {
    expect(
      parseIdentitySearch({
        tab: 'groups',
        q: 'Operators',
        status: 'disabled',
        page: 2,
      }),
    ).toMatchObject({
      tab: 'groups',
      q: 'Operators',
      status: 'disabled',
      page: 2,
    })
    expect(
      parseAccessSearch({
        tab: 'role-model',
        principal: 'administrator',
        sort: '-principal',
      }),
    ).toEqual({
      page: 1,
      pageSize: 20,
      principal: 'all',
      sort: '-principal',
    })
    expect(parseSortingSearch('name,name', ['name', 'type'])).toBe('')
    expect(parseSortingSearch('actions', ['name', 'type'])).toBe('')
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
})
