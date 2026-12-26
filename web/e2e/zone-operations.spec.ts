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
  const auditRequests: URL[] = []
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
      const requestUrl = new URL(route.request().url())
      auditRequests.push(requestUrl)
      const cursor = requestUrl.searchParams.get('cursor')
      return route.fulfill({
        json: {
          items: [
            {
              id: cursor
                ? '99999999-9999-4999-8999-999999999999'
                : '88888888-8888-4888-8888-888888888888',
              environment_id: environmentId,
              actor_kind: 'user',
              actor_id: session.user_id,
              action: cursor ? 'zones.delete' : 'zones.update',
              resource_type: 'zone',
              resource_id: zoneId,
              server_id: serverId,
              zone_id: zoneId,
              rrset_name: null,
              rrset_type: null,
              status: 'succeeded',
              request_id: cursor ? 'request-2' : 'request-1',
              details: {},
              error_code: null,
              created_at: '2026-01-01T00:00:00Z',
              completed_at: '2026-01-01T00:00:01Z',
            },
          ],
          next_cursor: cursor ? null : 'cursor-2',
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
  await page.route(
    `**/api/v1/environments/${environmentId}/audit-filter-choices?*`,
    (route) =>
      route.fulfill({
        json: {
          items:
            new URL(route.request().url()).searchParams.get('dimension') ===
            'action'
              ? [
                  { value: 'zones.update', label: 'zones.update' },
                  { value: 'zones.delete', label: 'zones.delete' },
                ]
              : [],
          next_cursor: null,
        },
      }),
  )
  await page.getByRole('link', { name: 'View audit', exact: true }).click()
  await expect(page).toHaveURL(
    new RegExp(`/environments/${environmentId}/audit\\?server=${serverId}`),
  )
  await expect(page.getByText('zones.update')).toBeVisible()
  await page.getByRole('button', { name: 'Next' }).click()
  await expect(page.getByText('zones.delete')).toBeVisible()
  await page.getByRole('combobox', { name: 'Action', exact: true }).click()
  await page.getByRole('option', { name: 'zones.update', exact: true }).click()
  await expect
    .poll(() =>
      auditRequests.some(
        (requestUrl) =>
          requestUrl.searchParams.get('action') === 'zones.update',
      ),
    )
    .toBe(true)
})

test('renders retained audit history when the server is removed', async ({
  page,
}) => {
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'viewer' },
  ])
  await page.route(
    (url) => url.pathname === `${prefix}/audit-events`,
    (route) =>
      route.fulfill({
        json: {
          items: [
            {
              id: '88888888-8888-4888-8888-888888888888',
              environment_id: environmentId,
              actor_kind: 'user',
              actor_id: session.user_id,
              action: 'server.detach',
              resource_type: 'server',
              resource_id: serverId,
              server_id: serverId,
              zone_id: null,
              rrset_name: null,
              rrset_type: null,
              status: 'succeeded',
              request_id: 'request-detach',
              details: {},
              error_code: null,
              created_at: '2026-01-01T00:00:00Z',
              completed_at: '2026-01-01T00:00:01Z',
            },
          ],
          next_cursor: null,
        },
      }),
  )

  await page.goto(`/environments/${environmentId}/audit?server=${serverId}`)
  await expect(
    page.getByRole('heading', { name: 'Audit trail', exact: true }),
  ).toBeVisible()
  await expect(page.getByText('server.detach')).toBeVisible()
  await expect(page.getByText('Server not found')).toHaveCount(0)
  await expect(
    page.getByRole('combobox', { name: 'Server', exact: true }),
  ).toContainText('Server (name unavailable)')
})
