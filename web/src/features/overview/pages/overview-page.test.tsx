// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from '@testing-library/react'
import type { AnchorHTMLAttributes, ReactNode } from 'react'
import '@testing-library/jest-dom/vitest'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'

import type { EnvironmentCensus } from '@/features/overview/api'
import { OverviewPage } from '@/features/overview/pages/overview-page'

vi.mock('@tanstack/react-router', () => ({
  Link: ({
    children,
    ...props
  }: { children: ReactNode } & Record<string, unknown>) => (
    <a
      {...(props as AnchorHTMLAttributes<HTMLAnchorElement>)}
      href={typeof props.to === 'string' ? props.to : undefined}
    >
      {children}
    </a>
  ),
}))

const environment = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Production',
  role: 'owner' as const,
}

const pinnedNow = new Date('2026-12-07T19:05:00Z')

function buildAuditDays(todayCount = 4, failedCount = 0, startedCount = 0) {
  const end = new Date(pinnedNow)
  end.setUTCHours(0, 0, 0, 0)
  return Array.from({ length: 20 }, (_, index) => {
    const isToday = index === 19
    const dayDate = new Date(end.getTime() - (19 - index) * 86_400_000)
    const succeeded = isToday
      ? Math.max(0, todayCount - failedCount - startedCount)
      : 0
    return {
      day: dayDate.toISOString().slice(0, 10),
      succeeded,
      failed: isToday ? failedCount : 0,
      started: isToday ? startedCount : 0,
      total: isToday ? todayCount : 0,
    }
  })
}

const completeCensus: EnvironmentCensus = {
  collected_at: '2026-12-07T19:00:00Z',
  servers: [
    {
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Bilbo primary',
      provider: 'powerdns-authoritative',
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
      provider: 'cloudflare',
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
    by_provider: [
      { key: 'powerdns-authoritative', count: 5 },
      { key: 'cloudflare', count: 0 },
    ],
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
  audit_activity: buildAuditDays(4, 1),
  audit_by_resource: [
    { key: 'records', count: 3 },
    { key: 'zones', count: 1 },
  ],
}

function response(data: unknown) {
  return Response.json(data, { status: 200 })
}

function renderApp(existingClient?: QueryClient) {
  const queryClient =
    existingClient ??
    new QueryClient({
      defaultOptions: {
        queries: { retry: false },
      },
    })

  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <OverviewPage />
      </QueryClientProvider>,
    ),
  }
}

beforeEach(() => {
  vi.spyOn(Date, 'now').mockReturnValue(pinnedNow.getTime())
})

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('OverviewPage', () => {
  it('renders interactive dashboard charts, plain-language freshness, and status rail without live DNS fan-out', async () => {
    let requestedAuditLimit: string | null = null
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname

      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({
            user_id: '33333333-3333-4333-8333-333333333333',
            email: 'operator@example.test',
            display_name: 'Operator',
            identity_provider: 'local',
            password_change_required: false,
            password_policy: { min_length: 12, max_length: 128 },
            csrf_token: 'csrf-test',
          }),
        ) as never
      if (path === '/api/v1/system/capabilities')
        return Promise.resolve(response({ is_system_admin: false })) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(response(completeCensus)) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`) {
        requestedAuditLimit = url.searchParams.get('limit')
        return Promise.resolve(
          response({
            items: [
              {
                id: '44444444-4444-4444-8444-444444444444',
                environment_id: environment.id,
                actor_kind: 'user',
                actor_id: '33333333-3333-4333-8333-333333333333',
                action: 'rrset.replace',
                resource_type: 'rrset',
                resource_id: 'example.test.',
                server_id: '22222222-2222-4222-8222-222222222222',
                zone_id: 'example.test.',
                status: 'succeeded',
                request_id: 'request-1',
                details: {},
                created_at: '2026-12-07T19:00:00Z',
                completed_at: '2026-12-07T19:00:01Z',
              },
            ],
            next_cursor: null,
          }),
        ) as never
      }
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    const { container } = renderApp()

    expect(screen.getByRole('status')).toHaveTextContent(
      'Loading environment overview…',
    )
    expect(
      await screen.findByRole('heading', { name: 'Production' }),
    ).toBeInTheDocument()

    expect(screen.getByText(/^Metrics gathered /)).toBeInTheDocument()
    expect(screen.getByLabelText('Metrics current')).toBeInTheDocument()
    expect(container.textContent).not.toMatch(/census/i)

    const rail = screen.getByRole('complementary')
    expect(
      within(rail).getByRole('heading', { name: 'Recent activity' }),
    ).toBeInTheDocument()
    expect(
      within(rail).queryByText('Authoritative zones'),
    ).not.toBeInTheDocument()
    expect(requestedAuditLimit).toBe('12')

    expect(
      screen.getByRole('heading', { name: 'Zones by configured server' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('heading', { name: 'Administrative writes' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('heading', {
        name: 'Administrative writes by resource',
      }),
    ).toBeInTheDocument()
    const resourceChart = screen.getByRole('img', {
      name: 'Administrative writes over the last 20 UTC days grouped by target resource',
    })
    expect(resourceChart).toBeInTheDocument()
    const recordsResourceLegend = screen.getByRole('button', {
      name: /Records.*3.*75%/,
    })
    expect(
      screen.queryByRole('button', { name: /RRsets/ }),
    ).not.toBeInTheDocument()
    expect(recordsResourceLegend).toHaveAttribute('aria-pressed', 'false')
    fireEvent.mouseEnter(recordsResourceLegend)
    expect(recordsResourceLegend).toHaveAttribute('aria-pressed', 'false')
    expect(
      resourceChart
        .querySelector('[data-category-bar="zones"]')
        ?.getAttribute('fill-opacity'),
    ).toBe('0.22')
    // Clicking while hovered pins the highlight instead of un-highlighting on mouseLeave.
    fireEvent.click(recordsResourceLegend)
    expect(recordsResourceLegend).toHaveAttribute('aria-pressed', 'true')
    fireEvent.mouseLeave(recordsResourceLegend)
    expect(
      resourceChart
        .querySelector('[data-category-bar="zones"]')
        ?.getAttribute('fill-opacity'),
    ).toBe('0.22')
    fireEvent.click(recordsResourceLegend)
    expect(recordsResourceLegend).toHaveAttribute('aria-pressed', 'false')
    expect(
      screen.getByRole('heading', { name: 'Records by DNS type' }),
    ).toBeInTheDocument()
    const providersHeading = screen.getByRole('heading', {
      name: 'Zones by provider',
    })
    const kindsHeading = screen.getByRole('heading', { name: 'Zone kinds' })
    const dnssecHeading = screen.getByRole('heading', {
      name: 'DNSSEC posture',
    })
    expect(
      providersHeading.compareDocumentPosition(kindsHeading) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
    expect(
      kindsHeading.compareDocumentPosition(dnssecHeading) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
    const providersSection = providersHeading.closest('section')!
    expect(
      within(providersSection).getByRole('img', {
        name: 'Zone distribution by DNS provider',
      }),
    ).toHaveTextContent('5')
    expect(
      within(providersSection).getByRole('button', {
        name: /PowerDNS.*5.*100%/,
      }),
    ).toBeInTheDocument()
    expect(
      within(providersSection).queryByRole('button', { name: /Cloudflare/ }),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('img', { name: 'Zone distribution by kind' }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Primary.*2.*40%/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Secondary.*0.*0%/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Native.*3.*60%/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('img', {
        name: 'Zone distribution by DNSSEC signing state',
      }),
    ).toBeInTheDocument()

    // Recharts histogram renders SVG bars, axis ticks, and interactive cell legend
    const writesChart = screen.getByRole('application', {
      name: /Daily administrative writes over the last 20 UTC days/,
    })
    expect(writesChart).toBeInTheDocument()
    expect(within(writesChart).getByText('TODAY')).toBeInTheDocument()
    expect(
      writesChart.querySelectorAll('.recharts-bar-rectangle').length,
    ).toBeGreaterThan(0)
    const succeededLegendButton = screen.getByRole('button', {
      name: /Succeeded.*3.*75%/,
    })
    const failedLegendButton = screen.getByRole('button', {
      name: /Failed.*1.*25%/,
    })
    expect(succeededLegendButton).toBeInTheDocument()
    fireEvent.mouseEnter(failedLegendButton)
    expect(writesChart.querySelector('[fill-opacity="0.22"]')).not.toBeNull()
    fireEvent.mouseLeave(failedLegendButton)

    // Recharts treemap renders proportional SVG tiles with type-only labels and a bottom count/share legend
    const treemapChart = screen.getByRole('img', {
      name: 'Proportional treemap of DNS records by type',
    })
    const aTile = treemapChart.querySelector('[data-treemap-tile="A"]')
    const aaaaTile = treemapChart.querySelector('[data-treemap-tile="AAAA"]')
    const txtTile = treemapChart.querySelector('[data-treemap-tile="TXT"]')
    expect(aTile).not.toBeNull()
    expect(aaaaTile).not.toBeNull()
    expect(txtTile).not.toBeNull()
    expect(aaaaTile).toHaveTextContent('AAAA')
    expect(aaaaTile).not.toHaveTextContent('25%')
    const tileArea = (tile: Element | null) => {
      const rect = tile?.querySelector('rect')
      return (
        Number(rect?.getAttribute('width') ?? 0) *
        Number(rect?.getAttribute('height') ?? 0)
      )
    }
    expect(tileArea(aTile)).toBeGreaterThan(tileArea(aaaaTile))
    expect(tileArea(aaaaTile)).toBeGreaterThan(tileArea(txtTile))

    const aaaaLegendButton = screen.getByRole('button', {
      name: /AAAA.*6.*25%/,
    })
    fireEvent.focus(aaaaLegendButton)
    expect(aaaaTile?.querySelector('rect')?.getAttribute('fill')).toContain(
      '22%',
    )
    expect(aTile?.getAttribute('opacity')).toBe('0.35')
    fireEvent.blur(aaaaLegendButton)

    // Focusing a ring legend slice updates the center readout and restores on blur
    const dnssecRing = screen.getByRole('img', {
      name: 'Zone distribution by DNSSEC signing state',
    })
    expect(dnssecRing).toHaveTextContent('80%')
    const unsignedButton = screen.getByRole('button', {
      name: /Unsigned.*1.*20%/,
    })
    fireEvent.focus(unsignedButton)
    expect(dnssecRing).toHaveTextContent('20%')
    expect(dnssecRing).toHaveTextContent('Unsigned')
    fireEvent.blur(unsignedButton)
    expect(dnssecRing).toHaveTextContent('80%')

    const serversHeading = screen.getByRole('heading', {
      name: 'Zones by configured server',
    })
    const serversSection = serversHeading.closest('section')!
    expect(within(serversSection).queryAllByRole('link')).toHaveLength(0)
    expect(
      within(serversSection).getByText('Bilbo primary'),
    ).toBeInTheDocument()
    expect(within(serversSection).getByText(/24/)).toBeInTheDocument()
    expect(within(serversSection).getAllByText(/records/)).toHaveLength(2)
    expect(
      within(serversSection).queryByText(/RRsets/i),
    ).not.toBeInTheDocument()
    expect(screen.getByText('Succeeded')).toBeInTheDocument()
    expect(screen.getByText('Failed')).toBeInTheDocument()
    expect(screen.getByText('rrset.replace')).toBeInTheDocument()
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument()
    expect(
      screen.getByRole('link', { name: 'Open DNS workbench' }),
    ).toHaveAttribute('to', '/environments/$environmentId/zones')
    expect(globalThis.fetch).not.toHaveBeenCalledWith(
      expect.stringMatching(/\/servers(?:\?|$|\/)/),
      expect.anything(),
    )
  })

  it('surfaces failed connections inline in server rows without a separate Needs attention band', async () => {
    const degradedCensus: EnvironmentCensus = {
      ...completeCensus,
      servers: [
        ...completeCensus.servers,
        {
          id: '99999999-9999-4999-8999-999999999999',
          name: 'Frankfurt secondary',
          provider: 'powerdns-authoritative',
          test_status: 'failed',
          test_code: 'timeout',
          zones_read: false,
          incomplete: false,
          zone_count: null,
          record_count: null,
        },
      ],
      zones: {
        complete: false,
        dnssec: { signed: 4, unsigned: 1, unknown: 0 },
        by_provider: [{ key: 'powerdns-authoritative', count: 5 }],
        by_kind: [{ key: 'native', count: 5 }],
      },
      records: {
        complete: false,
        models: ['rrsets'],
        by_type: [{ type: 'A', count: 14 }],
      },
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(response(degradedCensus)) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    const { container } = renderApp()

    expect(await screen.findByText('Frankfurt secondary')).toBeInTheDocument()
    const serversSection = screen
      .getByRole('heading', { name: 'Zones by configured server' })
      .closest('section')!
    expect(within(serversSection).queryAllByRole('link')).toHaveLength(0)
    expect(within(serversSection).getByText('Unreachable')).toBeInTheDocument()
    expect(serversSection).not.toHaveTextContent('—')
    expect(
      screen.queryByRole('heading', { name: 'Needs attention' }),
    ).not.toBeInTheDocument()
    expect(container.textContent).not.toMatch(/census/i)

    expect(
      screen.queryByText(/Counts reflect readable connections only/),
    ).not.toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Primary.*—.*—/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Secondary.*—.*—/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Native.*5.*—/ }),
    ).toBeInTheDocument()
  })

  it('presents a collecting metrics state before the first pass completes rather than claiming zero connections', async () => {
    const pendingCensus: EnvironmentCensus = {
      collected_at: null,
      servers: [],
      zones: {
        complete: false,
        dnssec: { signed: 0, unsigned: 0, unknown: 0 },
        by_provider: [],
        by_kind: [],
      },
      records: {
        complete: false,
        models: [],
        by_type: [],
      },
      audit_activity: [],
      audit_by_resource: [],
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(response(pendingCensus)) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    const { container } = renderApp()

    expect(await screen.findByText('Collecting metrics…')).toBeInTheDocument()
    expect(container.textContent).not.toMatch(/census/i)
    expect(
      screen.queryByRole('heading', { name: 'No DNS connections configured' }),
    ).not.toBeInTheDocument()
  })

  it('shows an unavailable state when metrics cannot be read', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(response({})) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(
          Response.json({ message: 'service unavailable' }, { status: 503 }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(
      await screen.findByText('Environment overview could not be loaded'),
    ).toBeInTheDocument()
  })

  it('shows an empty state when the catalog has no environments', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [], total: 0, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(await screen.findByText('No environment access')).toBeInTheDocument()
  })

  it.each(['owner', 'viewer'] as const)(
    'uses the shared no-server surface for a %s when collected metrics have no servers',
    async (role) => {
      vi.spyOn(globalThis, 'fetch').mockImplementation(((path: string) => {
        path = new URL(path, 'https://izena.test').pathname
        if (path === '/api/v1/environments')
          return Promise.resolve(
            response({
              items: [{ ...environment, role }],
              total: 1,
              limit: 100,
              offset: 0,
            }),
          ) as never
        if (path === '/api/v1/session')
          return Promise.resolve(
            response({ password_change_required: false }),
          ) as never
        if (path === `/api/v1/environments/${environment.id}/census`)
          return Promise.resolve(
            response({
              collected_at: '2026-12-07T19:00:00Z',
              servers: [],
              zones: {
                complete: true,
                dnssec: { signed: 0, unsigned: 0, unknown: 0 },
                by_provider: [],
                by_kind: [],
              },
              records: {
                complete: true,
                models: [],
                by_type: [],
              },
              audit_activity: buildAuditDays(0),
              audit_by_resource: [],
            }),
          ) as never
        if (path === `/api/v1/environments/${environment.id}/audit-events`)
          return Promise.resolve(
            response({ items: [], next_cursor: null }),
          ) as never
        throw new Error(`unexpected GET ${path}`)
      }) as never)

      renderApp()

      expect(
        await screen.findByRole('heading', {
          name: 'No DNS connections configured',
        }),
      ).toBeInTheDocument()
      if (role === 'owner')
        expect(
          screen.getByRole('link', { name: 'Configure server' }),
        ).toBeInTheDocument()
      else
        expect(
          screen.queryByRole('link', { name: 'Configure server' }),
        ).not.toBeInTheDocument()
    },
  )

  it('renders a scoped overview with Scoped access badge when the user has selected-zone access without an environment role', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({
            items: [{ id: environment.id, name: environment.name }],
            total: 1,
            limit: 100,
            offset: 0,
          }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(response(completeCensus)) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(
      await screen.findByRole('heading', { name: 'Production' }),
    ).toBeInTheDocument()
    expect(screen.getByText('Scoped access')).toBeInTheDocument()
    const serversSection = screen
      .getByRole('heading', { name: 'Zones by configured server' })
      .closest('section')!
    expect(within(serversSection).queryAllByRole('link')).toHaveLength(0)
    expect(
      within(serversSection).getByText('Bilbo primary'),
    ).toBeInTheDocument()
    expect(within(serversSection).getAllByText(/records/)).toHaveLength(2)
  })

  it('keeps the Zone kinds legend visible with dashes alongside DNSSEC posture when all servers are unreachable', async () => {
    const unreachableCensus: EnvironmentCensus = {
      collected_at: '2026-12-07T19:00:00Z',
      servers: [
        {
          id: '99999999-9999-4999-8999-999999999999',
          name: 'Frankfurt secondary',
          provider: 'powerdns-authoritative',
          test_status: 'failed',
          test_code: 'timeout',
          zones_read: false,
          incomplete: false,
          zone_count: null,
          record_count: null,
        },
      ],
      zones: {
        complete: false,
        dnssec: { signed: 0, unsigned: 0, unknown: 0 },
        by_provider: [],
        by_kind: [],
      },
      records: {
        complete: false,
        models: [],
        by_type: [],
      },
      audit_activity: buildAuditDays(0),
      audit_by_resource: [],
    }

    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const url = new URL(rawUrl, 'https://izena.test')
      const path = url.pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(response(unreachableCensus)) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(await screen.findByText('Frankfurt secondary')).toBeInTheDocument()
    expect(screen.getByText('Zone counts unavailable.')).toBeInTheDocument()
    expect(
      screen.queryByText(/Zone kinds are unavailable/),
    ).not.toBeInTheDocument()
    for (const kind of ['Primary', 'Secondary', 'Native']) {
      expect(
        screen.getByRole('button', { name: new RegExp(`${kind}.*—.*—`) }),
      ).toBeInTheDocument()
    }
    for (const posture of ['Signed', 'Unsigned', 'Unknown']) {
      expect(
        screen.getByRole('button', { name: new RegExp(`${posture}.*—.*—`) }),
      ).toBeInTheDocument()
    }
  })

  it('renders ForbiddenState on 403 and avoids trapping scoped users before snapshot refresh', async () => {
    const startedCensus: EnvironmentCensus = {
      collected_at: null,
      servers: [],
      zones: {
        complete: false,
        dnssec: { signed: 0, unsigned: 0, unknown: 0 },
        by_provider: [],
        by_kind: [],
      },
      records: {
        complete: false,
        models: [],
        by_type: [],
      },
      audit_activity: [],
      audit_by_resource: [],
    }
    let censusStatus = 200
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const path = new URL(rawUrl, 'https://izena.test').pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({
            items: [{ id: environment.id, name: environment.name }],
            total: 1,
            limit: 100,
            offset: 0,
          }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`) {
        if (censusStatus === 403) {
          return Promise.resolve(
            Response.json(
              { code: 'forbidden', detail: 'Access denied' },
              { status: 403 },
            ),
          ) as never
        }
        return Promise.resolve(response(startedCensus)) as never
      }
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    // Scoped user with servers: [] before snapshot refresh sees pending metrics rather than NoServersState
    expect(
      await screen.findByRole('link', { name: 'Open DNS workbench' }),
    ).toBeInTheDocument()
    expect(
      screen.queryByText('No DNS connections configured'),
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('link', { name: 'Configure server' }),
    ).not.toBeInTheDocument()

    cleanup()
    censusStatus = 403
    renderApp()
    expect(await screen.findByText('Access denied')).toBeInTheDocument()
  })

  it('shows Unconfirmed series separately from Succeeded when started writes exist', async () => {
    const inProgressCensus: EnvironmentCensus = {
      ...completeCensus,
      audit_activity: buildAuditDays(4, 1, 1),
    }
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const path = new URL(rawUrl, 'https://izena.test').pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`)
        return Promise.resolve(response(inProgressCensus)) as never
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    renderApp()

    expect(
      await screen.findByRole('button', { name: /Succeeded.*2.*50%/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Unconfirmed.*1.*25%/ }),
    ).toBeInTheDocument()
    expect(
      screen.getByRole('button', { name: /Failed.*1.*25%/ }),
    ).toBeInTheDocument()
  })

  it('withholds subset percentages and unread zeros when zone or record coverage is incomplete, and retains data on transient poll errors', async () => {
    const partialCensus: EnvironmentCensus = {
      ...completeCensus,
      collected_at: '2026-12-07T18:30:00Z',
      servers: [
        completeCensus.servers[0]!,
        {
          id: '99999999-9999-4999-8999-999999999999',
          name: 'Unreachable edge',
          provider: 'cloudflare',
          test_status: 'failed',
          test_code: 'timeout',
          zones_read: false,
          incomplete: false,
          zone_count: null,
          record_count: null,
        },
      ],
      zones: {
        complete: false,
        dnssec: { signed: 5, unsigned: 0, unknown: 0 },
        by_provider: [{ key: 'powerdns-authoritative', count: 5 }],
        by_kind: [{ key: 'native', count: 5 }],
      },
      records: {
        complete: false,
        models: ['rrsets'],
        by_type: [{ type: 'A', count: 14 }],
      },
    }

    let failCensusRefresh = false
    vi.spyOn(globalThis, 'fetch').mockImplementation(((rawUrl: string) => {
      const path = new URL(rawUrl, 'https://izena.test').pathname
      if (path === '/api/v1/environments')
        return Promise.resolve(
          response({ items: [environment], total: 1, limit: 100, offset: 0 }),
        ) as never
      if (path === '/api/v1/session')
        return Promise.resolve(
          response({ password_change_required: false }),
        ) as never
      if (path === `/api/v1/environments/${environment.id}/census`) {
        if (failCensusRefresh) {
          return Promise.resolve(
            Response.json(
              { code: 'unavailable', detail: 'Temporary blip' },
              { status: 503 },
            ),
          ) as never
        }
        return Promise.resolve(response(partialCensus)) as never
      }
      if (path === `/api/v1/environments/${environment.id}/audit-events`)
        return Promise.resolve(
          response({ items: [], next_cursor: null }),
        ) as never
      throw new Error(`unexpected GET ${path}`)
    }) as never)

    const { queryClient } = renderApp()

    expect(
      await screen.findByRole('heading', { name: 'Production' }),
    ).toBeInTheDocument()
    expect(screen.getByLabelText('Metrics stale')).toBeInTheDocument()

    // Records by DNS type withholds 100% share and shows partial coverage note.
    const recordsSection = screen
      .getByRole('heading', { name: 'Records by DNS type' })
      .closest('section')!
    expect(within(recordsSection).getByText(/Partial coverage/)).toBeVisible()
    expect(
      within(recordsSection).getByRole('button', { name: /A.*14.*—/ }),
    ).toBeInTheDocument()
    expect(within(recordsSection).queryByText('100%')).not.toBeInTheDocument()

    // DNSSEC posture and Zone kinds withhold 100% share and unread 0 counts.
    const dnssecSection = screen
      .getByRole('heading', { name: 'DNSSEC posture' })
      .closest('section')!
    const signedBtn = within(dnssecSection).getByRole('button', {
      name: /Signed.*5.*—/,
    })
    expect(
      within(dnssecSection).getByRole('button', { name: /Unsigned.*—.*—/ }),
    ).toBeInTheDocument()
    fireEvent.mouseEnter(signedBtn)
    expect(within(dnssecSection).queryByText('100%')).not.toBeInTheDocument()

    // Simulate a transient 503 background poll failure: loaded charts remain visible with inline warning.
    failCensusRefresh = true
    await queryClient.refetchQueries({
      queryKey: ['environments', environment.id, 'census'],
    })
    expect(
      await screen.findByText(/Metrics refresh failed/),
    ).toBeInTheDocument()
    expect(screen.getByText('Bilbo primary')).toBeInTheDocument()
  })
})
