// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import type { ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import type { EnvironmentSummary } from '@/features/environments/context'
import type {
  EnvironmentCensus,
  EnvironmentCensusServer,
} from '@/features/overview/api'
import { OverviewPage } from '@/features/overview/pages/overview-page'
import { createAppQueryClient } from '@/lib/query/query-client'

vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => (
    <a href={to}>{children}</a>
  ),
}))

const environment = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Production',
  role: 'owner' as const,
}

const pinnedNow = new Date('2026-12-07T19:05:00Z')

const completeCensus: EnvironmentCensus = {
  refresh_pending: false,
  collected_at: '2026-12-07T19:00:00Z',
  servers: [
    {
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Bilbo primary',
      provider: 'fixture-dns',
      provider_name: 'Fixture DNS',
      test_status: 'passed',
      test_code: 'ok',
      zones_read: true,
      incomplete: false,
      zone_count: 5,
      record_count: 24,
      record_model: 'rrsets',
    },
    {
      id: '33333333-2222-4222-8222-222222222222',
      name: 'Idle edge',
      provider: 'empty-provider',
      provider_name: 'Unused DNS',
      test_status: 'passed',
      test_code: 'ok',
      zones_read: true,
      incomplete: false,
      zone_count: 0,
      record_count: 0,
      record_model: 'records',
    },
  ],
  zones: {
    complete: true,
    dnssec: { signed: 4, unsigned: 1, unknown: 0 },
    by_provider: [{ key: 'fixture-dns', count: 5 }],
    by_kind: [
      { key: 'native', count: 3 },
      { key: 'primary', count: 2 },
    ],
  },
  records: {
    complete: true,
    models: ['rrsets'],
    by_type: [
      { type: 'A', count: 14 },
      { type: 'AAAA', count: 6 },
      { type: 'TXT', count: 4 },
    ],
  },
  audit_activity: [
    { day: '2026-12-06', succeeded: 1, failed: 0, started: 0, total: 1 },
    { day: '2026-12-07', succeeded: 1, failed: 1, started: 1, total: 3 },
  ],
  audit_by_resource: [
    { key: 'records', count: 3 },
    { key: 'zones', count: 1 },
  ],
}

const scoped = { id: environment.id, name: environment.name }
const unreachable: EnvironmentCensusServer = {
  ...completeCensus.servers[1]!,
  name: 'Unreachable edge',
  test_status: 'failed',
  test_code: 'timeout',
  zones_read: false,
  zone_count: null,
  record_count: null,
}

const recentEvent = {
  id: 'event',
  action: 'rrset.replace',
  resource_name: 'change.test.',
  created_at: completeCensus.collected_at,
  status: 'succeeded',
}
const recentActivity = { items: [recentEvent], next_cursor: null }

function mockOverview(
  census: EnvironmentCensus | (() => Response),
  target: EnvironmentSummary = environment,
  activity = () => Response.json({ items: [], next_cursor: null }),
) {
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    const { pathname } = new URL(
      input instanceof Request ? input.url : input,
      'https://app.test',
    )
    switch (pathname) {
      case '/api/v1/environments':
        return Response.json({
          items: [target],
          total: 1,
          limit: 100,
          offset: 0,
        })
      case '/api/v1/session':
        return Response.json({ password_change_required: false })
      case `/api/v1/environments/${environment.id}/census`:
        return typeof census === 'function' ? census() : Response.json(census)
      case `/api/v1/environments/${environment.id}/audit-events`:
        return activity()
      default:
        throw new Error(`Unexpected GET ${pathname}`)
    }
  })
}

function panel(name: string) {
  return within(screen.getByRole('heading', { name }).closest('section')!)
}
function renderApp(
  queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  }),
) {
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <OverviewPage environmentId={environment.id} />
      </QueryClientProvider>,
    ),
  }
}

beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(pinnedNow.getTime())
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('OverviewPage', () => {
  it('counts shared zones once in charts and shows both physical servers', async () => {
    mockOverview({
      ...completeCensus,
      servers: [
        ...completeCensus.servers,
        {
          ...completeCensus.servers[0]!,
          id: '55555555-5555-4555-8555-555555555555',
          name: 'Transfer receiver',
          degraded: true,
        },
      ],
    })
    renderApp()
    expect(screen.getByRole('status')).toBeVisible()
    expect(await screen.findByLabelText('Metrics current')).toBeVisible()
    const servers = panel('Zones by configured server')
    expect(servers.getAllByText('5')).toHaveLength(2)
    expect(servers.getAllByText('24')).toHaveLength(2)
    expect(servers.getByText('Degraded')).toBeVisible()
    expect(servers.queryByText(/RRsets/i)).toBeNull()

    const providers = panel('Zones by provider')
    expect(providers.getByRole('img')).toHaveTextContent('5')
    expect(
      providers.getByRole('button', { name: /Fixture DNS.*5.*100%/ }),
    ).toBeVisible()
    expect(providers.queryByRole('button', { name: /Unused DNS/ })).toBeNull()
    const kinds = panel('Zone kinds')
    expect(kinds.getByRole('button', { name: /Primary.*2.*40%/ })).toBeVisible()
    expect(
      kinds.getByRole('button', { name: /Secondary.*0.*0%/ }),
    ).toBeVisible()
    expect(kinds.getByRole('button', { name: /Native.*3.*60%/ })).toBeVisible()

    const treemap = panel('Records by DNS type')
    const tile = treemap
      .getByRole('img')
      .querySelector('[data-treemap-tile="AAAA"]')
    expect(tile).toHaveTextContent(/^AAAA$/)
    const type = treemap.getByRole('button', { name: /AAAA.*6.*25%/ })
    fireEvent.focus(type)
    expect(
      treemap.getByRole('img').querySelector('[data-treemap-tile="A"]'),
    ).toHaveAttribute('opacity', '0.35')
    fireEvent.blur(type)
  })

  it('keeps unconfirmed writes separate and pins a resource across pointer exit', async () => {
    mockOverview(completeCensus)
    renderApp()
    expect(
      await screen.findByRole('button', { name: /Succeeded.*2.*50%/ }),
    ).toBeVisible()
    expect(
      screen.getByRole('button', { name: /Unconfirmed.*1.*25%/ }),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: /Failed.*1.*25%/ })).toBeVisible()
    expect(
      panel('Administrative writes').getByRole('application'),
    ).toHaveTextContent('TODAY')

    expect(
      panel('Administrative writes').getByRole('application'),
    ).toHaveTextContent('DEC 6')
    const resources = panel('Administrative writes by resource')
    const records = resources.getByRole('button', { name: /Records.*3.*75%/ })
    const zones = () =>
      resources.getByRole('img').querySelector('[data-category-bar="zones"]')
    fireEvent.mouseEnter(records)
    expect(records).toHaveAttribute('aria-pressed', 'false')
    fireEvent.click(records)
    fireEvent.mouseLeave(records)
    expect(records).toHaveAttribute('aria-pressed', 'true')
    expect(zones()).toHaveAttribute('fill-opacity', '0.22')
    fireEvent.click(records)
    expect(records).toHaveAttribute('aria-pressed', 'false')
    expect(zones()).toHaveAttribute('fill-opacity', '1')
  })

  it('previews the focused signing state, restores the total on blur and clears a pin with Escape', async () => {
    mockOverview(completeCensus)
    renderApp()
    const ring = await screen.findByRole('img', {
      name: /DNSSEC signing state/,
    })
    expect(ring).toHaveTextContent('80%')
    expect(ring.querySelector('svg[tabindex="0"]')).toBeNull()
    expect(ring.querySelectorAll('.recharts-pie-sector')).toHaveLength(2)
    const unsigned = screen.getByRole('button', { name: /Unsigned.*1.*20%/ })
    fireEvent.focus(unsigned)
    expect(unsigned).toHaveAttribute('aria-pressed', 'false')
    expect(ring).toHaveTextContent('20%')
    expect(ring).toHaveTextContent('Unsigned')
    fireEvent.blur(unsigned)
    expect(ring).toHaveTextContent('80%')
    fireEvent.click(unsigned)
    expect(ring).toHaveTextContent('20%')
    fireEvent.keyDown(unsigned, { key: 'Escape' })
    expect(unsigned).toHaveAttribute('aria-pressed', 'false')
    expect(ring).toHaveTextContent('80%')
  })

  it.each(['owner', 'viewer', 'scoped'] as const)(
    'offers only permitted actions with no visible servers for %s access',
    async (role) => {
      mockOverview(
        { ...completeCensus, servers: [] },
        role === 'scoped' ? scoped : { ...environment, role },
      )
      renderApp()
      expect(
        await screen.findByRole('heading', {
          name: 'No DNS connections configured',
        }),
      ).toBeVisible()
      const configure = screen.queryByRole('link', { name: 'Configure server' })
      const workbench = screen.queryByRole('link', {
        name: 'Open DNS workbench',
      })
      if (role === 'owner') expect(configure).toBeVisible()
      else expect(configure).toBeNull()
      if (role === 'scoped') expect(workbench).toBeVisible()
      else expect(workbench).toBeNull()
    },
  )

  it('keeps scoped counts during refresh without exposing the collection time', async () => {
    mockOverview(
      {
        ...completeCensus,
        refresh_pending: true,
        collected_at: null,
        servers: completeCensus.servers.map((server) => ({
          ...server,
          inventory_state: 'pending',
        })),
      },
      scoped,
    )
    renderApp()
    expect(await screen.findByText('Scoped access')).toBeVisible()
    expect(screen.getByText(/Refresh pending/)).toBeVisible()
    expect(screen.queryByText(/Metrics gathered/)).toBeNull()
    const servers = screen
      .getByRole('heading', { name: 'Zones by configured server' })
      .closest('section')
    expect(servers).toHaveTextContent('24 records')
    expect(servers).toHaveTextContent('0 records')
    expect(servers?.querySelector('a')).toBeNull()
  })

  const unread: EnvironmentCensus = {
    ...completeCensus,
    servers: [unreachable],
    zones: {
      complete: false,
      dnssec: { signed: 0, unsigned: 0, unknown: 0 },
      by_provider: [],
      by_kind: [],
    },
    records: { complete: false, models: [], by_type: [] },
  }

  it.each(['pending', 'unavailable'] as const)(
    'shows %s inventory without implying an empty connection',
    async (state) => {
      const pending = state === 'pending'
      mockOverview({
        ...unread,
        collected_at: null,
        refresh_pending: pending,
        servers: [
          {
            ...unreachable,
            test_status: 'passed',
            test_code: 'ok',
            inventory_state: state,
            incomplete: true,
          },
        ],
      })
      renderApp()
      expect(
        await screen.findByText(
          pending ? 'Inventory pending' : 'Inventory unavailable',
        ),
      ).toBeVisible()
      expect(
        screen.queryByText(
          pending ? 'Inventory unavailable' : 'Inventory pending',
        ),
      ).toBeNull()
      if (pending) {
        expect(screen.getByText('Collecting metrics…')).toBeVisible()
        expect(screen.queryByText('Zone list unavailable')).toBeNull()
      } else {
        expect(screen.getByText('Zone list unavailable')).toBeVisible()
        expect(screen.queryByText('Collecting metrics…')).toBeNull()
      }
      expect(screen.queryByText('No zones configured.')).toBeNull()
      expect(
        screen.queryByRole('link', { name: 'Configure server' }),
      ).toBeNull()
    },
  )

  it('withholds unread counts and the treemap when every server is unreachable', async () => {
    mockOverview(unread)
    renderApp()
    expect(await screen.findByText('Zone counts unavailable.')).toBeVisible()
    const records = panel('Records by DNS type')
    expect(records.getByText(/Record counts are unavailable/)).toBeVisible()
    expect(records.queryByRole('img')).toBeNull()
    for (const label of [
      'Primary',
      'Secondary',
      'Native',
      'Signed',
      'Unsigned',
      'Unknown',
    ]) {
      expect(
        screen.getByRole('button', { name: new RegExp(`${label}.*—.*—`) }),
      ).toBeVisible()
    }
  })

  it('reloads recent activity when the user retries a failed read', async () => {
    let available = false
    mockOverview(completeCensus, environment, () =>
      available
        ? Response.json(recentActivity)
        : Response.json({}, { status: 503 }),
    )
    renderApp()
    const retry = await screen.findByRole('button', { name: 'Retry' })
    available = true
    fireEvent.click(retry)
    expect(await screen.findByText(recentEvent.resource_name)).toBeVisible()
  })

  it.each(['census', 'audit-events'])(
    'withholds both overview snapshots after a denied %s through failures, remount and focus',
    async (endpoint) => {
      const client = createAppQueryClient()
      const queryKey = ['environments', environment.id]
      client.setQueryDefaults(queryKey, { retryDelay: 0 })
      let status = 200
      let reads = 0
      const pending = Promise.withResolvers<void>()
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
        const path = new URL(
          input instanceof Request ? input.url : input,
          'https://app.test',
        ).pathname
        if (path === '/api/v1/environments')
          return Response.json({
            items: [environment],
            total: 1,
            limit: 100,
            offset: 0,
          })
        if (path === '/api/v1/session')
          return Response.json({ password_change_required: false })
        reads++
        if (status === 403 && !path.endsWith(`/${endpoint}`))
          await pending.promise
        else if (status !== 200) return Response.json({}, { status })
        if (path.endsWith('/census')) return Response.json(completeCensus)
        if (path.endsWith('/audit-events')) return Response.json(recentActivity)
        throw new Error(`unexpected GET ${path}`)
      })
      const first = renderApp(client)
      expect(await screen.findByText('Bilbo primary')).toBeVisible()
      expect(await screen.findByText(recentEvent.resource_name)).toBeVisible()
      status = 403
      // The other snapshot may still be fresh, or a request for it may be in flight.
      const late =
        endpoint === 'census'
          ? client.refetchQueries({ queryKey: [...queryKey, 'audit-events'] })
          : undefined
      await client.invalidateQueries({ queryKey: [...queryKey, endpoint] })
      expect(await screen.findByText('Access denied')).toBeVisible()
      pending.resolve()
      await late
      expect(reads).toBe(late ? 4 : 3)
      for (const [, data] of client.getQueriesData({ queryKey }))
        expect(data).toBeUndefined()
      const expectWithdrawn = async () => {
        expect(
          await screen.findByText('Environment overview could not be loaded'),
        ).toBeVisible()
        expect(screen.queryByText('Bilbo primary')).toBeNull()
        expect(screen.queryByText(recentEvent.resource_name)).toBeNull()
      }
      const retry = () =>
        fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
      status = 503
      retry()
      await expectWithdrawn()
      first.unmount()
      renderApp(client)
      await expectWithdrawn()
      const beforeFocus = reads
      fireEvent(window, new Event('visibilitychange'))
      await waitFor(() => expect(reads).toBeGreaterThan(beforeFocus))
      await expectWithdrawn()
      status = 200
      retry()
      expect(await screen.findByText('Bilbo primary')).toBeVisible()
      expect(await screen.findByText(recentEvent.resource_name)).toBeVisible()
    },
  )

  it('withholds subset percentages and unread zeros when zone or record coverage is incomplete, and retains data on transient poll errors', async () => {
    const partialCensus: EnvironmentCensus = {
      ...completeCensus,
      collected_at: '2026-12-07T18:30:00Z',
      expires_at: '2026-12-07T19:06:00Z',
      servers: [completeCensus.servers[0]!, unreachable],
      zones: {
        complete: false,
        dnssec: { signed: 5, unsigned: 0, unknown: 0 },
        by_provider: [{ key: 'fixture-dns', count: 5 }],
        by_kind: [{ key: 'native', count: 5 }],
      },
      records: {
        complete: false,
        models: ['rrsets'],
        by_type: [{ type: 'A', count: 14 }],
      },
    }

    let failCensusRefresh = false

    mockOverview(() =>
      failCensusRefresh
        ? Response.json({ code: 'unavailable' }, { status: 503 })
        : Response.json(partialCensus),
    )
    const { queryClient } = renderApp()
    expect(await screen.findByLabelText('Metrics stale')).toBeVisible()
    expect(
      panel('Zones by configured server').getByText('Unreachable'),
    ).toBeVisible()
    expect(screen.getByRole('button', { name: /Primary.*—.*—/ })).toBeVisible()
    expect(screen.getByRole('button', { name: /Native.*5.*—/ })).toBeVisible()
    const records = panel('Records by DNS type')
    expect(records.getByText(/Partial coverage/)).toBeVisible()
    expect(records.getByRole('button', { name: /A.*14.*—/ })).toBeVisible()
    expect(records.queryByText('100%')).toBeNull()
    const dnssec = panel('DNSSEC posture')
    expect(dnssec.getByRole('button', { name: /Unsigned.*—.*—/ })).toBeVisible()
    fireEvent.mouseEnter(dnssec.getByRole('button', { name: /Signed.*5.*—/ }))
    expect(dnssec.queryByText('100%')).toBeNull()

    failCensusRefresh = true
    await queryClient.refetchQueries({
      queryKey: ['environments', environment.id, 'census'],
    })
    expect(
      await screen.findByText(/Metrics refresh failed/),
    ).toBeInTheDocument()
    expect(screen.getByText('Bilbo primary')).toBeInTheDocument()
    vi.mocked(Date.now).mockReturnValue(pinnedNow.getTime() + 120000)
    fireEvent(document, new Event('visibilitychange'))
    expect(await screen.findByText(/Zone inventory expired/)).toBeVisible()
    expect(
      screen.queryByRole('heading', { name: 'Records by DNS type' }),
    ).toBeNull()
    expect(
      screen.getByRole('application', { name: /Daily administrative writes/ }),
    ).toBeVisible()
    expect(
      screen.getByText(/20-day total: 4 administrative writes/),
    ).toBeInTheDocument()
  })
})
