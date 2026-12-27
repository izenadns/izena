// @vitest-environment jsdom

import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vite-plus/test'
import {
  environment,
  mockOverview,
  renderRefreshableOverview,
  renderApp,
  panel,
  pinnedNow,
} from './overview-test-helpers'
import { inventorySample } from '@/lib/product-fixture'
import type {
  EnvironmentInventory,
  EnvironmentCensusServer,
} from '@/lib/api/openapi.gen'

const withoutActivity = { audit_activity: [], audit_by_resource: [] }
const scoped = { id: environment.id, name: environment.name }
const unreachable: EnvironmentCensusServer = {
  ...inventorySample.servers[1]!,
  name: 'Unreachable edge',
  test_status: 'failed',
  test_code: 'timeout',
  zones_read: false,
  zone_count: null,
  record_count: null,
}

describe('OverviewPage', () => {
  it('counts shared zones once in charts and shows both physical servers', async () => {
    mockOverview({
      ...withoutActivity,
      inventory: {
        ...inventorySample,
        servers: [
          ...inventorySample.servers,
          {
            ...inventorySample.servers[0]!,
            id: '55555555-5555-4555-8555-555555555555',
            name: 'Transfer receiver',
            degraded: true,
          },
        ],
      },
    })
    renderApp()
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

  it('previews the focused signing state, restores the total on blur and clears a pin with Escape', async () => {
    mockOverview({ ...withoutActivity, inventory: inventorySample })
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
        { ...withoutActivity, inventory: { ...inventorySample, servers: [] } },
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
        ...withoutActivity,
        inventory: {
          ...inventorySample,
          refresh_pending: true,
          collected_at: null,
          servers: inventorySample.servers.map((server) => ({
            ...server,
            inventory_state: 'pending',
          })),
        },
      },
      scoped,
    )
    renderApp()
    expect(await screen.findByText(/Refresh pending/)).toBeVisible()
    expect(screen.queryByText(/Metrics gathered/)).toBeNull()
    const servers = screen
      .getByRole('heading', { name: 'Zones by configured server' })
      .closest('section')
    expect(servers).toHaveTextContent('24 records')
    expect(servers).toHaveTextContent('0 records')
    expect(servers?.querySelector('a')).toBeNull()
  })

  const unread: EnvironmentInventory = {
    ...inventorySample,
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
        ...withoutActivity,
        inventory: {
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
        },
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
    mockOverview({ ...withoutActivity, inventory: unread })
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

  it('withholds subset percentages and unread zeros when zone or record coverage is incomplete, and retains data on transient poll errors', async () => {
    const partialInventory: EnvironmentInventory = {
      ...inventorySample,
      collected_at: '2026-12-07T18:30:00Z',
      expires_at: '2026-12-07T19:06:00Z',
      servers: [inventorySample.servers[0]!, unreachable],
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

    const failRefresh = renderRefreshableOverview({
      ...withoutActivity,
      inventory: partialInventory,
    })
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

    await failRefresh()
    expect(screen.getByText('Bilbo primary')).toBeInTheDocument()
    vi.mocked(Date.now).mockReturnValue(pinnedNow.getTime() + 120000)
    fireEvent(document, new Event('visibilitychange'))
    expect(await screen.findByText(/Zone inventory expired/)).toBeVisible()
    expect(
      screen.queryByRole('heading', { name: 'Records by DNS type' }),
    ).toBeNull()
  })
})
