import { expect, test } from '@playwright/test'
import { environmentId, mockApplicationReads } from './helpers/application'
import {
  directoryPage,
  zoneDirectory,
  mockDNSReads,
  nativeZone,
  primaryServer,
} from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { openZoneActions } from './helpers/zone-actions'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
const serverId = primaryServer.id
const zonePath = `/api/v1/environments/${environmentId}/servers/${serverId}/zones/${nativeZone.id}`
const workbench = `/environments/${environmentId}/zones?server=${serverId}&zone=${nativeZone.id}`
const rrset = {
  resource_version: 'B'.repeat(43),
  name: 'www.example.test.',
  type: 'A',
  ttl: 300,
  records: [
    { content: '192.0.2.10', disabled: false },
    {
      content: '192.0.2.11',
      disabled: true,
      options: { disabled: { boolean: true } },
    },
  ],
  comments: [],
}

test.beforeEach(async ({ page }) => {
  await mockApplicationReads(page)
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
})

test('removes one member and deletes the RRset with its updated version', async ({
  page,
}) => {
  let zone = { ...nativeZone, rrsets: [rrset] }
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: zone }))
  await page.route(
    (url) => url.pathname === `${zonePath}/rrsets`,
    (route) => {
      if (route.request().method() === 'PATCH') {
        expect(route.request().headers()['izena-expected-version']).toBe(
          'B'.repeat(43),
        )
        expect(route.request().postDataJSON()).toEqual({
          base: rrset,
          changes: [{ original: rrset.records[1] }],
        })
        const replaced = {
          ...rrset,
          resource_version: 'C'.repeat(43),
          records: [{ content: '192.0.2.10', disabled: false }],
        }
        zone = { ...zone, rrsets: [replaced] }
        return route.fulfill({ json: replaced })
      }
      expect(route.request().method()).toBe('DELETE')
      expect(
        Object.fromEntries(new URL(route.request().url()).searchParams),
      ).toEqual({ name: rrset.name, type: rrset.type })
      expect(route.request().headers()['izena-expected-version']).toBe(
        'C'.repeat(43),
      )
      zone = { ...zone, rrsets: [] }
      return route.fulfill({ status: 204 })
    },
  )

  await page.goto(workbench)
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await page.getByRole('button', { name: 'remove' }).last().click()
  await page.getByLabel('IPv4 address').first().fill('192.0.2.10')
  await page.getByRole('button', { name: 'Replace RRset' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  await expect(page.getByText('192.0.2.11', { exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Del', exact: true }).click()
  await page.getByRole('button', { name: 'Delete RRset' }).last().click()
  await expect(
    page.getByText('The provider reports no RRsets in this zone.'),
  ).toBeVisible()
})

test('preserves disabled record state when an rrset is saved unchanged', async ({
  page,
}) => {
  let submitted: {
    records: { content: string; options?: unknown }[]
  } | null = null
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: { ...nativeZone, rrsets: [rrset] } }),
  )
  await page.route(`**${zonePath}/rrsets`, (route) => {
    expect(route.request().method()).toBe('PUT')
    submitted = route.request().postDataJSON() as typeof submitted
    return route.fulfill({ json: rrset })
  })

  await page.goto(workbench)
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(page.getByRole('checkbox', { name: 'Disabled' })).toBeChecked()
  const replaceButton = page.getByRole('button', { name: 'Replace RRset' })
  await replaceButton.click()

  await expect
    .poll(() => submitted?.records)
    .toEqual([
      { content: '192.0.2.10' },
      { content: '192.0.2.11', options: { disabled: { boolean: true } } },
    ])
})

test('shows out-of-band zone changes after refresh and removes the deleted zone', async ({
  page,
}) => {
  let zoneExists = true
  let currentZone = { ...nativeZone, rrsets: [rrset] }
  await page.route(zoneDirectory, (route) =>
    route.fulfill({
      json: directoryPage(serverId, zoneExists ? [currentZone] : []),
    }),
  )
  await page.route(`**${zonePath}`, (route) => {
    if (route.request().method() === 'DELETE') {
      expect(route.request().headers()['izena-expected-version']).toBe(
        currentZone.zone_context,
      )
      zoneExists = false
      return route.fulfill({ status: 204 })
    }
    return route.fulfill({ json: currentZone })
  })
  await page.goto(workbench)
  await expect(page.getByText('12', { exact: true }).first()).toBeVisible()
  currentZone = {
    ...currentZone,
    serial: 13,
    rrsets: [
      {
        ...rrset,
        records: [{ content: '192.0.2.20', disabled: false }],
      },
    ],
  }
  const refresh = page.waitForRequest(
    `**/environments/${environmentId}/zones/refresh`,
  )
  const actions = await openZoneActions(page)
  await actions
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  expect((await refresh).method()).toBe('POST')
  await expect(page.getByText('13', { exact: true }).first()).toBeVisible()
  await expect(
    (await openZoneActions(page)).getByRole('button', {
      name: 'Refresh zone',
      exact: true,
    }),
  ).toBeEnabled()
  await expect(page.getByText('Zone list refresh failed.')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await expect(page.getByText('192.0.2.20')).toBeVisible()

  await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Delete zone' })
    .click()
  await expect(
    page.getByRole('heading', { name: 'This environment has no zones yet' }),
  ).toBeVisible()
})
