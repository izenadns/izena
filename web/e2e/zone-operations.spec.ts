import { zoneCapabilities } from './helpers/dns-capabilities'
import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  problem,
  session,
} from './helpers/application'
import {
  directoryPage,
  zoneDirectory,
  mockDNSReads,
  primaryServer,
} from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { openZoneActions } from './helpers/zone-actions'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
const serverId = primaryServer.id
const prefix = `/api/v1/environments/${environmentId}`
const zoneId = 'example.test.'
const zonePath = `${prefix}/servers/${serverId}/zones/${zoneId}`

test.beforeEach(async ({ page }) => {
  await mockApplicationReads(page)
})

test('shows the actions supported by each zone kind and scopes audit', async ({
  page,
}) => {
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  let dnssecUpdateObserved = false
  let dnssecUnknown = false
  let dnssecUnavailable = false
  let zoneDetailReads = 0
  let zoneKind: 'native' | 'primary' | 'secondary' = 'primary'
  let auditParent: string | null = null
  const secondary = {
    ...primaryServer,
    id: '88888888-8888-4888-8888-888888888888',
    name: 'Secondary DNS',
  }
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [primaryServer, secondary],
        total: 2,
        limit: 100,
        offset: 0,
      },
    }),
  )
  const metadata = () => ({
    role: 'owner',
    id: zoneId,
    name: zoneId,
    kind: zoneKind,
    serial: 12,
    dnssec: dnssecUpdateObserved,
    rrsets: [],
  })
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [metadata()]) }),
  )
  await page.route(`**${zonePath}`, (route) => {
    zoneDetailReads++
    return route.fulfill({
      json: {
        ...metadata(),
        zone_context: 'A'.repeat(43),
        capabilities: zoneCapabilities(zoneKind),
        dnssec_details: dnssecUnavailable
          ? undefined
          : dnssecUnknown
            ? { enabled: true }
            : {
                enabled: dnssecUpdateObserved,
                active: dnssecUpdateObserved,
              },
        rrsets: [],
      },
    })
  })
  await page.route(`**${zonePath}/dnssec`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      'A'.repeat(43),
    )
    expect(route.request().method()).toBe('PUT')
    expect(route.request().postDataJSON()).toEqual({ enabled: true })
    dnssecUpdateObserved = true
    return route.fulfill({ json: { enabled: true, active: true } })
  })
  await page.route(`**${zonePath}/actions/*`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      'A'.repeat(43),
    )
    if (new URL(route.request().url()).pathname.endsWith('/actions/axfr')) {
      expect(route.request().method()).toBe('POST')
      return route.fulfill({ json: { status: 'accepted' } })
    }
    return route.fulfill({
      status: 503,
      contentType: 'application/problem+json',
      body: JSON.stringify({
        ...problem(503),
        detail: 'Provider unavailable.',
        code: 'dependency_unavailable',
      }),
    })
  })
  await page.route(
    (url) => url.pathname === `${prefix}/audit-events`,
    (route) => {
      auditParent = new URL(route.request().url()).searchParams.get('parent')
      return route.fulfill({
        json: {
          items: [
            {
              id: '88888888-8888-4888-8888-888888888888',
              environment_id: environmentId,
              actor_kind: 'user',
              actor_id: session.user_id,
              action: 'zones.update',
              resource_type: 'zone',
              resource_id: zoneId,
              parent: { kind: 'dns.server', id: serverId },
              item_id: zoneId,
              status: 'failed',
              request_id: 'request-1',
              parent_name: 'Primary DNS',
              details: {
                parent_name: 'Primary DNS',
                item_name: 'example.test.',
              },
              error_code: 'dns_provider_validation',
              created_at: '2026-01-01T00:00:00Z',
              completed_at: '2026-01-01T00:00:01Z',
            },
          ],
          next_cursor: null,
        },
      })
    },
  )

  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=${zoneId}`,
  )
  await page.getByRole('button', { name: 'Secure zone', exact: true }).click()
  const readsBeforeChange = zoneDetailReads
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Secure zone', exact: true })
    .click()
  await expect.poll(() => dnssecUpdateObserved).toBe(true)
  await expect(
    page.getByRole('button', { name: 'Disable DNSSEC' }),
  ).toBeVisible()
  expect(zoneDetailReads).toBe(readsBeforeChange + 1)

  const primaryActions = await openZoneActions(page)
  await expect(primaryActions.getByRole('button')).toHaveText([
    'Refresh zone',
    'Rectify zone',
    'Notify servers',
    'Export BIND',
  ])
  await primaryActions
    .getByRole('button', { name: 'Notify servers', exact: true })
    .click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Send NOTIFY', exact: true })
    .click()
  await expect(
    page.getByRole('heading', { name: 'Send NOTIFY?' }),
  ).toBeVisible()
  await expect(
    page.getByRole('dialog').getByText(/Provider unavailable/),
  ).toBeVisible()
  await expect(
    page
      .getByRole('status', { includeHidden: true })
      .filter({ hasText: 'DNS request failed' }),
  ).toHaveCount(0)

  zoneKind = 'secondary'
  await page.reload()
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  const secondaryActions = await openZoneActions(page)
  await expect(secondaryActions.getByRole('button')).toHaveText([
    'Refresh zone',
    'Request AXFR',
    'Export BIND',
  ])
  await secondaryActions
    .getByRole('button', { name: 'Request AXFR', exact: true })
    .click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Request AXFR', exact: true })
    .click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByRole('status')).toContainText('DNS request completed')
  dnssecUnknown = true
  await page.reload()
  await page.getByRole('button', { name: 'View DNSSEC details' }).click()
  await expect(
    page.getByRole('dialog').getByText('Not reported', { exact: true }),
  ).toBeVisible()
  dnssecUnavailable = true
  await page.reload()
  await expect(page.getByText('DNSSEC state unavailable.')).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Secure zone', exact: true }),
  ).toHaveCount(0)

  await page.goto(`/environments/${environmentId}/servers`)
  await expect(page.getByRole('button', { name: /Primary DNS/ })).toBeVisible()
  await expect(
    page.getByRole('button', { name: /Secondary DNS/ }),
  ).toBeVisible()
  await page.getByRole('button', { name: /Primary DNS/ }).click()
  await page.getByRole('link', { name: 'View audit', exact: true }).click()
  await expect(page).toHaveURL(
    (url) =>
      url.pathname === `/environments/${environmentId}/audit` &&
      url.searchParams.get('parent') === `dns.server:${serverId}`,
  )
  await expect(page.getByText('zones.update')).toBeVisible()
  expect(auditParent).toBe(`dns.server:${serverId}`)
  const row = page.getByRole('row').filter({ hasText: 'zones.update' })
  await expect(
    row.getByText('The DNS provider rejected the request'),
  ).toBeVisible()
  await expect(row.getByText('Server / Resource')).toHaveCount(0)
})
