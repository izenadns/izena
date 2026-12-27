import { environmentId } from './helpers/application'
import {
  directoryPage,
  zoneDirectory,
  primaryServer,
  serverCensus,
} from './helpers/dns'
import { zoneCapabilities } from './helpers/dns-capabilities'

import {
  layoutFixture,
  expectTableScroll,
  expectFirstRowBelowHeader,
  expectIndexMetadata,
  expectTreemapLayout,
  expectPointerTooltip,
  compactViewports,
  dashboardViewports,
  sectionLayout,
  expectInDocument,
} from './helpers/layout'
import { expect, test, type Page } from '@playwright/test'
const serverId = '22222222-2222-4222-8222-222222222222'
const zoneId = 'example.test.'
const prefix = `/api/v1/environments/${environmentId}`

async function dnsLayoutFixture(page: Page) {
  const server = { ...primaryServer, id: serverId, name: 'Primary' }
  const rrsets = Array.from({ length: 40 }, (_, index) => ({
    name: `host-${String(index).padStart(2, '0')}.${zoneId}`,
    type: 'A',
    ttl: 300,
    records: [{ content: `192.0.2.${index + 1}`, disabled: false }],
    comments: [],
  }))
  const zones = Array.from({ length: 40 }, (_, index) => ({
    role: 'owner',
    id: index ? `zone-${String(index).padStart(2, '0')}.test.` : zoneId,
    name: index ? `zone-${String(index).padStart(2, '0')}.test.` : zoneId,
    kind: 'native',
    capabilities: zoneCapabilities('native'),
    dnssec: false,
    serial: 1,
    rrsets: [],
  }))
  await layoutFixture(
    page,
    1,
    true,
    serverCensus(server, { signed: 0, unsigned: zones.length, unknown: 0 }, [
      { type: 'A', count: zones.length * rrsets.length - 41 },
      { type: 'TXT', count: 35 },
      { type: 'CAA', count: 5 },
      { type: 'PTR', count: 1 },
    ]).inventory,
  )
  await page.route(`**${prefix}/**`, (route) => {
    const url = new URL(route.request().url()),
      path = decodeURIComponent(url.pathname)
    if (path === `${prefix}/servers`)
      return route.fulfill({
        json: { items: [server], total: 1, limit: 100, offset: 0 },
      })
    if (path === `${prefix}/servers/${serverId}`)
      return route.fulfill({ json: server })
    if (zoneDirectory(url)) {
      const term = url.searchParams.get('search') ?? ''
      return route.fulfill({
        json: directoryPage(
          serverId,
          zones.filter((zone) => zone.name.includes(term)),
        ),
      })
    }
    if (path === `${prefix}/servers/${serverId}/zones`)
      return route.fulfill({ json: { items: zones } })
    const zone = zones.find(
      (item) => path === `${prefix}/servers/${serverId}/zones/${item.id}`,
    )
    if (zone)
      return route.fulfill({
        json: { ...zone, zone_context: 'A'.repeat(43), rrsets },
      })
    return route.fallback()
  })
}

for (const viewport of compactViewports) {
  for (const surface of ['zones', 'servers'] as const) {
    test(`${surface} keeps results reachable in document flow at ${viewport.width}x${viewport.height}`, async ({
      page,
    }) => {
      await page.setViewportSize(viewport)
      await dnsLayoutFixture(page)
      await page.goto(`/environments/${environmentId}/${surface}`)
      const result = page.getByText(
        surface === 'zones' ? 'host-19' : 'zone-19.test.',
        { exact: true },
      )
      await expectInDocument(page, result, viewport.width)
      const index = page.getByRole('navigation', {
        name: surface === 'zones' ? 'DNS zones' : 'Configured servers',
      })
      await expectIndexMetadata(index, surface === 'zones' ? 3 : 2)

      await expectFirstRowBelowHeader(page)
    })
  }
}

test('the compact DNS index can clear an active search', async ({ page }) => {
  await dnsLayoutFixture(page)
  await page.goto(`/environments/${environmentId}/zones`)
  const search = page.getByRole('searchbox', { name: 'Zone search' })
  await search.fill('zone-19')
  const clear = page.getByRole('button', { name: 'Clear', exact: true })
  await expect(clear).toBeEnabled()
  await clear.click()
  await expect(search).toHaveValue('')
})

test('roomy desktop keeps DNS workbench headers fixed while rows scroll', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 900 })
  await dnsLayoutFixture(page)
  await page.goto(`/environments/${environmentId}/zones`)
  await expectTableScroll(
    page,
    page.getByRole('columnheader', { name: /^Name/ }),
    page.getByRole('searchbox', { name: 'Search', exact: true }),
    page.getByText('host-19', { exact: true }),
    'rows',
  )
})

test('tooltips follow the pointer within a single DNS tile or ring slice', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await dnsLayoutFixture(page)
  await page.goto(`/environments/${environmentId}`)
  for (const [name, shape, label] of [
    [/Proportional treemap/, '[data-treemap-tile="A"] rect', 'Records'],
    [/Zone distribution by DNS provider/, '.recharts-sector', 'Zones'],
  ] as const) {
    await expectPointerTooltip(page.getByRole('img', { name }), shape, label)
  }

  const treemap = page.getByRole('img', { name: /Proportional treemap/ })
  await treemap.locator('[data-treemap-tile="TXT"] rect').hover()
  const tooltip = treemap.locator('.recharts-tooltip-wrapper')
  await expect(tooltip.getByText('TXT', { exact: true })).toBeVisible()
  await expect(tooltip.getByText('35', { exact: true })).toBeVisible()
})

for (const { layout, ...viewport } of dashboardViewports) {
  test(`DNS inventory stays aligned at ${viewport.width}px`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    await dnsLayoutFixture(page)
    await page.goto(`/environments/${environmentId}`)
    await expect(
      page.getByRole('link', { name: 'Open DNS workbench', exact: true }),
    ).toHaveAttribute('href', `/environments/${environmentId}/zones`)
    const serversHeading = page.getByRole('heading', {
      name: 'Zones by configured server',
      exact: true,
    })
    await expect(serversHeading).toBeVisible()
    const status = page.getByRole('img', { name: 'Connection healthy' })
    expect((await status.boundingBox())!.x).toBeCloseTo(
      (await serversHeading.boundingBox())!.x,
      0,
    )
    const treemap = page.getByRole('img', {
      name: 'Proportional treemap of DNS records by type',
      exact: true,
    })
    await expectTreemapLayout(treemap, 'A', 'TXT', 'CAA')

    const writes = await sectionLayout(page, 'Administrative writes')
    const records = await sectionLayout(page, 'Records by DNS type')
    const provider = await sectionLayout(page, 'Zones by provider')
    expect(provider.style).toEqual(records.style)
    if (layout === 'wide') {
      expect(records.top).toBe(provider.top)
      expect(records.width).toBeCloseTo(writes.width, 0)
    } else {
      expect(provider.top).toBeGreaterThan(records.top)
    }
    for (const name of ['Zone kinds', 'DNSSEC posture']) {
      const ring = await sectionLayout(page, name)
      expect(ring.style).toEqual(records.style)
      expect(ring.width).toBeCloseTo(provider.width, 0)
      expect(ring.top === provider.top).toBe(layout !== 'phone')
    }
  })
}
