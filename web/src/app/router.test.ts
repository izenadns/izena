// @vitest-environment jsdom
import { parseAccessSearch } from '@/features/access/search'
import { parseIdentitySearch } from '@/features/identities/identity-search'
import { parseDnsSearch } from '@/features/zones/search'
import { createMemoryHistory } from '@tanstack/react-router'

import { afterEach, describe, expect, it, vi } from 'vite-plus/test'

import { getRouter } from '@/app/router'

const environmentId = '11111111-1111-4111-8111-111111111111'

const serverId = '22222222-2222-4222-8222-222222222222'

afterEach(() => vi.restoreAllMocks())

describe('frontend route contracts', () => {
  it.each([
    { path: '/tokens', gated: false },
    { path: '/session/password-change', gated: true },
  ])('checks the session once when entering $path', async ({ path, gated }) => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async () =>
        Response.json({ password_change_required: gated, csrf_token: 'csrf' }),
      )
    const router = getRouter()
    router.update({
      context: router.options.context,
      history: createMemoryHistory({ initialEntries: [path] }),
    })
    await router.load()
    expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/api/v1/session'])
    expect(router.state.matches.at(-1)).toMatchObject({
      routeId: path,
      status: 'success',
    })
  })

  it('renders session-ended without fetching the expired session', async () => {
    const fetch = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('Unexpected request'))
    const router = getRouter()
    router.update({
      context: router.options.context,
      history: createMemoryHistory({ initialEntries: ['/session/ended'] }),
    })
    await router.load()
    expect(fetch).not.toHaveBeenCalled()
    expect(router.state.matches.at(-1)).toMatchObject({
      routeId: '/session/ended',
      status: 'success',
    })
  })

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
      parseIdentitySearch({
        tab: 'unsupported',
        status: 'pending',
        q: ['Operators'],
        page: -1,
        pageSize: 999,
      }),
    ).toEqual({ tab: 'users', status: 'all', q: '', page: 1, pageSize: 20 })
  })

  it('discards unsupported access views and principals', () => {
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
