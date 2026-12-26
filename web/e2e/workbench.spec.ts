import {
  serverCapabilities,
  zoneCapabilities,
} from './helpers/dns-capabilities'
import { expect, test, type Page, type Route } from '@playwright/test'
import {
  mockApplicationReads,
  problem,
  environmentId,
} from './helpers/application'
import {
  directoryCopy,
  directoryPage,
  primaryServer,
  serverCensus,
  zoneDirectory as directory,
} from './helpers/dns'
import { readFile } from 'node:fs/promises'

import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { openZoneActions } from './helpers/zone-actions'

const serverId = '22222222-2222-4222-8222-222222222222'
const zoneId = 'example.test.'
const prefix = `/api/v1/environments/${environmentId}`
const zonesURL = `/environments/${environmentId}/zones`
const selectedZoneURL = `${zonesURL}?server=${serverId}&zone=${zoneId}`
const directoryPath = `${prefix}/zones`
const serversURL = `/environments/${environmentId}/servers`
const serversRoute = `**${prefix}/servers?*`
const serverPath = `${prefix}/servers/${serverId}`
const inventoryPath = `${serverPath}/zones`
const zonePath = `${inventoryPath}/${zoneId}`
const otherServerId = '33333333-3333-4333-8333-333333333333'
const publishedKey = '257 3 13 published-key'
const publishedRRset = { name: zoneId, type: 'DNSKEY', records: [publishedKey] }
const signedDetails = {
  enabled: true,
  active: true,
  keys: [
    {
      id: 1,
      key_type: 'csk',
      active: true,
      published: true,
      key_tag: 1,
      dnskey: publishedKey,
      ds: ['1 13 2 DIGEST'],
    },
  ],
}
const environment = {
  id: environmentId,
  name: 'Alpha',
  role: 'owner',
}
const beta = {
  ...environment,
  id: '66666666-6666-4666-8666-666666666666',
  name: 'Beta',
}
const server = { ...primaryServer, id: serverId }
const address = {
  resource_version: 'B'.repeat(43),
  name: 'www.example.test.',
  type: 'A',
  ttl: 300,
  records: [{ content: '192.0.2.10', disabled: false }],
  comments: [],
}
const zone = {
  zone_context: 'A'.repeat(43),
  role: 'owner',
  id: zoneId,
  name: zoneId,
  kind: 'primary',
  capabilities: zoneCapabilities('primary'),
  serial: 12,
  dnssec: false,
  dnssec_details: { enabled: false, active: false, keys: [] },
  rrsets: [address],
}
const otherZone = {
  ...zone,
  id: 'other.test.',
  name: 'other.test.',
  rrsets: [],
}
const otherZonePath = `${inventoryPath}/${otherZone.id}`
const blueZone = { ...zone, id: 'blue', name: 'blue.test.', rrsets: [] }
const unavailable = {
  ...problem(503, 'Zone service is temporarily unavailable'),
  code: 'zone_service_unavailable',
}
const failRead = (route: Route) =>
  route.fulfill({ status: 503, json: unavailable })
const passingProbe = (route: Route) =>
  route.fulfill({ json: { status: 'passed', code: 'ok' } })
const timedOut = {
  ...unavailable,
  status: 504,
  detail: 'The DNS provider timed out',
  code: 'dns_provider_outcome_unknown',
}
const notDispatched = {
  ...unavailable,
  detail: 'The operation stopped before submission to the DNS provider',
  code: 'dns_not_dispatched',
}
const accessDenied = {
  status: 403,
  json: {
    ...unavailable,
    status: 403,
    code: 'forbidden',
    detail: 'Access denied.',
  },
}

function listServers<T extends { id: string }>(
  page: Page,
  items: readonly T[],
) {
  return page.route(serversRoute, (route) =>
    route.fulfill({
      json: { items, total: items.length, limit: 100, offset: 0 },
    }),
  )
}

async function watchCatalog(page: Page) {
  const primary = {
    ...server,
    scope_revision: 'owner',
    inventory_revision: 'initial',
  }
  const items = [primary]
  await page.clock.install()
  await listServers(page, items)
  const poll = async (
    change: 'scope_revision' | 'inventory_revision' = 'inventory_revision',
  ) => {
    const read = page.waitForRequest(`**${zonePath}`)
    primary[change] += '+'
    await page.clock.fastForward(61_000)
    await read
  }
  return { primary, items, poll }
}

async function watchServerPair(page: Page, name: string) {
  const { primary, items } = await watchCatalog(page)
  const other = { ...primary, id: otherServerId, name }
  items.push(other)
  return { primary, other }
}

async function editAddress(page: Page, value: string) {
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const draft = page
    .getByRole('dialog')
    .getByLabel('IPv4 address', { exact: true })
  await draft.fill(value)
  return draft
}

async function holdNext(page: Page, url: string) {
  const pending = Promise.withResolvers<Route>()
  await page.route(url, (route) => pending.resolve(route), { times: 1 })
  return pending
}

async function holdZoneDelete(page: Page, path = zonePath) {
  const pending = Promise.withResolvers<Route>()
  await page.route(`**${path}`, (route) =>
    route.request().method() === 'DELETE'
      ? pending.resolve(route)
      : route.fallback(),
  )
  return pending
}

for (const [name, role] of [
  ['Delete zone', 'admin'],
  ['Disable DNSSEC', 'operator'],
] as const) {
  test(`a fresh ${role} role blocks the open ${name} confirmation`, async ({
    page,
  }) => {
    const signed = { ...zone, dnssec: true, dnssec_details: signedDetails }
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({ json: signed }),
    )
    await page.goto(selectedZoneURL)
    const open = page.getByRole('button', { name, exact: true })
    await expect(open).toBeVisible()
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({ json: { ...signed, role } }),
    )
    await open.click()
    await expect(page.getByText('Your access').locator('..')).toContainText(
      role,
    )
    await expect(
      page.getByRole('dialog').getByRole('button', { name, exact: true }),
    ).toBeDisabled()
  })
}

test('zone deletion can retry before dispatch but stays blocked after failed readback', async ({
  page,
}) => {
  await page.goto(zonesURL)
  await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
  const dialog = page.getByRole('dialog')
  const confirm = dialog.getByRole('button', {
    name: 'Delete zone',
    exact: true,
  })
  const stopped = await holdZoneDelete(page)
  await confirm.click()
  await (await stopped.promise).fulfill({ status: 503, json: notDispatched })
  await expect(dialog.getByText(notDispatched.detail)).toBeVisible()
  await expect(dialog).not.toContainText('may have taken effect')
  await expect(confirm).toBeEnabled()
  await page.route(`**${zonePath}`, failRead)
  const retry = await holdZoneDelete(page)
  await confirm.click()
  await (await retry.promise).fulfill({ status: 504, json: timedOut })
  await expect(dialog.getByText(timedOut.detail)).toBeVisible()
  await expect(confirm).toBeDisabled()
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(dialog).toHaveCount(0)
  await expect(
    page.getByText('Zone refresh failed — showing last-read records'),
  ).toBeVisible()
  let actions = await openZoneActions(page)
  await expect(
    actions.getByRole('button', { name: 'Export BIND' }),
  ).toBeDisabled()
  await page.unroute(`**${zonePath}`, failRead)
  await actions
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  actions = await openZoneActions(page)
  await expect(
    actions.getByRole('button', { name: 'Export BIND' }),
  ).toBeEnabled()
})

test.beforeEach(async ({ page }) => {
  await mockApplicationReads(page)
  await mockEnvironmentCatalog(page, [environment])
  await listServers(page, [server])
  await page.route(`**${inventoryPath}`, (route) =>
    route.fulfill({ json: { items: [{ ...zone, rrsets: [] }] } }),
  )
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [zone]) }),
  )
  await page.route(`**${directoryPath}/refresh`, (route) =>
    route.fulfill({ status: 202 }),
  )
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: zone }))
})

test.afterEach(async ({ page }) => {
  const signingReads = (await page.requests()).filter(
    (request) =>
      request.method() === 'GET' &&
      /\/zones\/[^/]+\/dnssec$/.test(new URL(request.url()).pathname),
  )
  expect(signingReads.map((request) => request.url())).toEqual([])
})

test('uses zone capabilities for actions, DNSSEC and record creation', async ({
  page,
}) => {
  const {
    serial: _serial,
    dnssec: _signing,
    dnssec_details: _keys,
    ...inventoryZone
  } = zone
  await page.route(`**${inventoryPath}`, (route) =>
    route.fulfill({ json: { items: [inventoryZone] } }),
  )
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [inventoryZone]) }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...inventoryZone,
        capabilities: {
          ...zone.capabilities,
          view_soa: false,
          edit_soa: false,
          record_types: ['TXT'],
          custom_record_types: false,
          record_comments: false,
          record_options: [],
          actions: [],
          dnssec: {
            inspect: false,
            key_metadata: false,
            signing: 'unsupported',
          },
        },
      },
    }),
  )
  await page.goto(zonesURL)
  await expect(page.getByText('Signing', { exact: true })).toHaveCount(0)
  await expect(page.getByText('SOA parameters', { exact: true })).toHaveCount(0)
  const actions = await openZoneActions(page)
  await expect(actions.getByRole('button')).toHaveText([
    'Refresh zone',
    'Export BIND',
  ])
  await page.keyboard.press('Tab')
  await expect(
    actions.getByRole('button', { name: 'Refresh zone' }),
  ).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('button', { name: 'More actions' })).toBeFocused()
  await expect(actions).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Secure zone' })).toHaveCount(0)
  await page.getByRole('button', { name: '+ RRset' }).click()
  const picker = page.getByRole('combobox', { name: 'Record type' })
  await expect(page.getByRole('group', { name: 'Comments' })).toHaveCount(0)
  await expect(page.getByRole('checkbox', { name: 'disabled' })).toHaveCount(0)
  await expect(picker).toContainText('TXT')
  await picker.click()
  await expect(page.getByRole('option', { name: 'Other / raw' })).toHaveCount(0)
  await expect(page.getByRole('option', { name: 'TXT Metadata' })).toBeVisible()
  await page.goto(serversURL)
  await expect(
    page.getByRole('cell', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('columnheader', { name: 'SOA serial' }),
  ).toHaveCount(0)
})

test('selects an offered zone kind and opens the created zone outside the inventory page', async ({
  page,
}) => {
  let submitted: unknown
  const created = {
    ...zone,
    id: 'new.example.test.',
    name: 'new.example.test.',
  }
  const cursors: (string | null)[] = []
  await page.route(`**${serverPath}/capabilities`, (route) =>
    route.fulfill({
      json: {
        ...serverCapabilities,
        zone_kinds: [
          {
            id: 'hosted',
            label: 'Hosted',
            fields: [
              { key: 'regions', label: 'Regions', required: true },
              {
                key: 'serial_policy',
                label: 'SOA serial policy',
                description: 'Enter DATE or INCREASE.',
                required: false,
              },
            ],
          },
        ],
      },
    }),
  )
  await page.route(directory, (route) => {
    cursors.push(new URL(route.request().url()).searchParams.get('cursor'))
    return route.fulfill({
      json: { ...directoryPage(serverId, [zone]), next_cursor: 'next' },
    })
  })
  await page.route(`**${inventoryPath}`, (route) => {
    expect(route.request().method()).toBe('POST')
    submitted = route.request().postDataJSON()
    return route.fulfill({ status: 201, json: created })
  })
  await page.route(`**${inventoryPath}/${created.id}`, (route) =>
    route.fulfill({ json: created }),
  )
  await page.goto(zonesURL)
  await page.getByRole('button', { name: '+ New zone' }).click()
  const picker = page.getByRole('combobox', { name: 'Zone kind' })
  await expect(picker).toContainText('Hosted')
  await picker.click()
  await expect(page.getByRole('option', { name: 'Native' })).toHaveCount(0)
  await page.getByRole('option', { name: 'Hosted' }).click()
  await page.getByLabel('Zone name').fill('new.example.test')
  await page.getByLabel('Regions').fill('eu-west, us-east')
  await page.getByLabel('SOA serial policy').fill('INCREASE')
  await page.getByRole('button', { name: 'Create zone', exact: true }).click()
  await expect
    .poll(() => submitted)
    .toEqual({
      name: 'new.example.test',
      kind: 'hosted',
      settings: {
        regions: ['eu-west', 'us-east'],
        serial_policy: ['INCREASE'],
      },
    })
  await expect(
    page.getByRole('heading', { name: created.name, exact: true }),
  ).toBeVisible()
  expect(cursors.length).toBeGreaterThan(0)
  expect(cursors.every((cursor) => cursor === null)).toBe(true)
})

test('configures connector settings from the zone header', async ({ page }) => {
  const { poll } = await watchCatalog(page)
  let reads = 0
  let patch: unknown
  let role = 'owner'
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...zone,
        role,
        capabilities: {
          ...zone.capabilities,
          settings: [
            {
              key: 'serial_policy',
              label: 'SOA serial policy',
              kind: 'enum',
              read_only: false,
              resettable: true,
              options: [
                { value: 'DATE', label: 'Date-based serial' },
                { value: 'INCREASE', label: 'Increase by one' },
              ],
            },
          ],
        },
      },
    }),
  )
  await page.route(`**${zonePath}/settings`, (route) => {
    if (route.request().method() === 'PATCH') {
      expect(route.request().headers()['izena-expected-version']).toBe(
        zone.zone_context,
      )
      patch = route.request().postDataJSON()
      return route.fulfill({
        json: { values: { serial_policy: { string: 'INCREASE' } } },
      })
    }
    reads++
    return route.fulfill({
      json: { values: { serial_policy: { string: 'DATE' } } },
    })
  })

  await page.goto(zonesURL)
  const configure = page.getByRole('button', { name: 'Configure', exact: true })
  await expect(
    page.getByRole('button', { name: /^(More actions|Configure|\+ RRset)$/ }),
  ).toHaveText([/^More actions/, 'Configure', '+ RRset'])
  expect(reads).toBe(0)
  await expect(
    page.getByRole('heading', { name: 'Zone settings' }),
  ).toHaveCount(0)

  await configure.click()
  const sheet = page.getByRole('dialog', { name: `Configure ${zoneId}` })
  const policy = sheet.getByRole('combobox', { name: 'SOA serial policy' })
  await expect(policy).toContainText('Date-based serial')
  await sheet.getByRole('button', { name: 'Cancel' }).click()
  await poll()
  const fresh = await holdNext(page, `**${zonePath}/settings`)
  await configure.click()
  await expect(sheet.getByText('Reading settings…')).toBeVisible()
  await expect(policy).toHaveCount(0)
  await (
    await fresh.promise
  ).fulfill({ json: { values: { serial_policy: { string: 'DATE' } } } })
  await policy.click()
  await page.getByRole('option', { name: 'Increase by one' }).click()
  await poll()
  await expect(sheet.getByText('DNS data changed')).toBeVisible()
  await expect(policy).toContainText('Increase by one')
  await poll('scope_revision')
  await expect(policy).toContainText('Increase by one')
  await sheet.getByRole('button', { name: 'Save settings' }).click()

  await expect(sheet).toBeHidden()
  expect(patch).toEqual({
    set: { serial_policy: { string: 'INCREASE' } },
    reset: [],
  })

  role = 'viewer'
  await page.reload()
  await expect(
    page.getByRole('button', { name: 'View settings', exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: '+ RRset' })).toHaveCount(0)
  const actions = await openZoneActions(page)
  await expect(actions.getByRole('button')).toHaveText([
    'Refresh zone',
    'Export BIND',
  ])
})

test('the category filter shows every matching type and isolates unknown codes', async ({
  page,
}) => {
  const rrsets = ['CDS', 'CDNSKEY', 'NSEC3PARAM', 'TYPE65400'].map((type) => ({
    ...address,
    name: `${type.toLowerCase()}.${zoneId}`,
    type,
  }))
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: { ...zone, rrsets } }),
  )
  await page.goto(zonesURL)
  const category = page.getByRole('combobox', { name: 'Category', exact: true })
  const table = page.getByRole('table')
  await expect(table.getByRole('row')).toHaveCount(5)
  await category.click()
  await page.getByRole('option', { name: 'Security', exact: true }).click()
  await expect(table.getByRole('row')).toHaveCount(4)
  for (const type of ['CDS', 'CDNSKEY', 'NSEC3PARAM'])
    await expect(table.getByText(type, { exact: true })).toBeVisible()
  await category.click()
  await page.getByRole('option', { name: 'Other', exact: true }).click()
  await expect(table.getByRole('row')).toHaveCount(2)
  await expect(table.getByText('TYPE65400', { exact: true })).toBeVisible()
})

for (const workbench of ['servers', 'zones']) {
  test(`${workbench} activity survives temporary failures but stays hidden after denial until recovery`, async ({
    page,
  }) => {
    await page.clock.install()
    const servers = workbench === 'servers'
    const audit = servers
      ? `${serverPath}/audit-events`
      : `${prefix}/audit-events`
    let status = 200
    let resource = 'previous.test.'
    await page.route(`**${audit}?*`, (route) => {
      if (status === 403) return route.fulfill(accessDenied)
      if (status === 503) return route.fulfill({ status, json: unavailable })
      const item = {
        id: 'event',
        action: 'rrset.replace',
        resource_name: resource,
        created_at: server.created_at,
        status: 'succeeded',
      }
      return route.fulfill({ json: { items: [item], next_cursor: null } })
    })
    await page.goto(`/environments/${environmentId}/${workbench}`)
    const event = page.getByText(resource)
    await expect(event).toBeVisible()
    status = 503
    await page.clock.fastForward(6_000)
    await page.evaluate(() =>
      window.dispatchEvent(new Event('visibilitychange')),
    )
    await expect(page.getByText('Activity refresh failed.')).toBeVisible()
    await expect(event).toBeVisible()
    const retry = page.getByRole('button', { name: 'Retry', exact: true })
    status = 403
    await retry.click()
    const error = page.getByText('Activity could not be loaded.')
    await expect(error).toBeVisible()
    await expect(event).toHaveCount(0)

    // Visit another page, then return to the same query during an outage.
    const navigation = page.getByRole('navigation', {
      name: 'Primary navigation',
    })
    await navigation
      .getByRole('link', { name: servers ? 'DNS' : 'Servers' })
      .click()
    await expect(
      page.getByRole('heading', {
        name: servers ? zoneId : server.name,
        exact: true,
      }),
    ).toBeVisible()
    status = 503
    const failed = page.waitForResponse(`**${audit}?*`)
    await navigation
      .getByRole('link', { name: servers ? 'Servers' : 'DNS' })
      .click()
    await (await failed).finished()
    await page.clock.runFor(2_000)
    await expect(error).toBeVisible()
    await expect(event).toHaveCount(0)
    resource = 'current.test.'
    status = 200
    await retry.click()
    await expect(page.getByText(resource)).toBeVisible()
    await expect(event).toHaveCount(0)
  })
}

test('selected-zone-only users view scoped overview and audit while hiding environment administration controls', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 900 })
  await mockEnvironmentCatalog(page, [
    { id: environment.id, name: environment.name },
  ])
  const census = serverCensus(server, { signed: 0, unsigned: 1, unknown: 0 }, [
    { type: 'A', count: 1 },
  ])
  await page.route(`**${prefix}/census`, (route) =>
    route.fulfill({
      json: {
        ...census,
        collected_at: null,
        audit_by_resource: [{ key: 'records', count: 1 }],
      },
    }),
  )
  await listServers(page, [{ ...server, role: undefined }])
  const scopedZone = { ...zone, role: 'operator' }
  const row = {
    ...scopedZone,
    rrsets: [],
    observed_counts: observedCounts(1, 1),
  }
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [row]) }),
  )
  await page.route(`**${inventoryPath}`, (route) =>
    route.fulfill({ json: { items: [row] } }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: scopedZone }),
  )

  const scopedAuditItem = {
    id: '55555555-5555-4555-8555-555555555555',
    environment_id: environmentId,
    server_id: serverId,
    server_name: server.name,
    actor_kind: 'user',
    actor_id: environmentId,
    actor_name: 'Operator',
    action: 'rrset.replace',
    resource_type: 'rrset',
    resource_id: zoneId,
    zone_id: zoneId,
    status: 'succeeded',
    request_id: 'scoped-req-1',
    details: {},
    created_at: '2026-01-01T00:00:00Z',
  }
  for (const scope of [prefix, serverPath])
    await page.route(`**${scope}/audit-events?*`, (route) =>
      route.fulfill({ json: { items: [scopedAuditItem], next_cursor: null } }),
    )

  await page.goto('/')
  await expect(page).toHaveURL('/')
  await expect(
    page.getByRole('heading', { name: environment.name, exact: true }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('heading', { name: 'Zones by configured server' })
      .locator('../..'),
  ).toContainText('1 zone')
  await expect(page.getByText('Inventory unavailable')).toHaveCount(0)
  await expect(
    page.getByText(/Metrics gathered|Collecting metrics/),
  ).toHaveCount(0)
  const navigation = page.getByRole('navigation', {
    name: 'Primary navigation',
  })
  await navigation.getByRole('link', { name: 'Servers', exact: true }).click()
  const cells = page
    .getByRole('row')
    .filter({ hasText: zoneId })
    .getByRole('cell')
  await expect(cells.nth(4)).toHaveText('1')
  await expect(cells.nth(5)).toHaveText('1')
  for (const name of ['RRsets', 'Records'])
    await expect(
      page.getByRole('columnheader', { name, exact: true }),
    ).toBeVisible()

  for (const name of [
    'Test connection',
    'Configure',
    'Remove server',
    '+ Add server',
    'Check all',
  ])
    await expect(page.getByRole('button', { name, exact: true })).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: 'Recent activity' }),
  ).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'View audit', exact: true }),
  ).toBeVisible()

  await navigation.getByRole('link', { name: 'DNS', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(page.getByText('192.0.2.10', { exact: true })).toBeVisible()
  await expect(
    page.getByRole('button', { name: '+ RRset', exact: true }),
  ).toBeVisible()
  for (const name of ['+ New zone', 'Delete zone'])
    await expect(page.getByRole('button', { name, exact: true })).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: 'Recent activity' }),
  ).toBeVisible()

  await navigation.getByRole('link', { name: 'Audit', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'Audit trail', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('row').filter({ hasText: 'rrset.replace' }),
  ).toBeVisible()

  await page.setViewportSize({ width: 375, height: 812 })
  await page.route(directory, (route) =>
    route.fulfill({
      json: { ...directoryPage(serverId, []), complete: false },
    }),
  )
  await page.goto(zonesURL)
  await expect(page.getByText('The zone list is incomplete')).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Refresh zone list' }),
  ).toHaveCount(0)
})

test('uses effective zone permissions alongside a weaker environment role', async ({
  page,
}) => {
  await mockEnvironmentCatalog(page, [{ ...environment, role: 'viewer' }])
  await listServers(page, [{ ...server, role: 'viewer' }])
  const operatorZone = { ...zone, role: 'operator' }
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [operatorZone]) }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: operatorZone }),
  )
  await page.goto(zonesURL)
  await expect(page.getByText('192.0.2.10', { exact: true })).toBeVisible()
  await expect(
    page.getByRole('button', { name: '+ RRset', exact: true }),
  ).toBeVisible()
  for (const name of [
    '+ New zone',
    'Delete zone',
    'Secure zone',
    'Edit SOA RRset',
  ])
    await expect(page.getByRole('button', { name, exact: true })).toHaveCount(0)
})

test('retries failed server discovery and opens the first zone form with an empty directory', async ({
  page,
}) => {
  await page.route(serversRoute, failRead)
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, []) }),
  )
  await page.goto(zonesURL)
  await expect(
    page.getByRole('heading', { name: 'DNS could not be loaded' }),
  ).toBeVisible()
  await page.unroute(serversRoute, failRead)
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(
    page.getByText('This environment has no zones yet'),
  ).toBeVisible()
  await page.getByRole('button', { name: '+ New zone' }).click()
  await expect(page.getByRole('dialog').getByLabel('Zone name')).toBeEditable()
})

test('shows discovery progress without reporting healthy connections as failed', async ({
  page,
}) => {
  await page.clock.install()
  const empty = directoryPage(serverId, [])
  const loaded = directoryPage(serverId, [zone])
  const pending = { complete: false, refresh_pending: true }
  let result = { ...empty, refresh_failed: true }
  await page.route(directory, (route) => route.fulfill({ json: result }))
  await page.route(`**${directoryPath}/refresh`, (route) => {
    result = { ...empty, ...pending }
    return route.fulfill({ status: 202 })
  })
  await page.goto(zonesURL)
  const progress = page.getByText('Refreshing zone list…')
  const warning = page.getByText(/could not be read/)
  const retry = page.getByRole('button', { name: 'Refresh zone list' })
  await expect(page.getByText('Zone list refresh failed.')).toBeVisible()
  const recovery = await holdNext(page, `**${directoryPath}/refresh`)
  await retry.click()
  await expect(retry).toBeDisabled()
  result = { ...empty, refresh_pending: true }
  await (await recovery.promise).fulfill({ status: 202 })
  await expect(progress).toBeVisible()
  result = empty
  await page.clock.fastForward(2100)
  await expect(
    page.getByText('This environment has no zones yet'),
  ).toBeVisible()
  await expect(retry).toBeEnabled()
  await retry.click()
  await expect(progress).toBeVisible()
  await expect(page.getByText('The zone list is incomplete')).toBeVisible()
  await expect(warning).toHaveCount(0)
  await expect(retry).toHaveCount(0)

  result = { ...loaded, ...pending }
  await page.clock.fastForward(2100)
  const record = page.getByRole('cell', { name: '192.0.2.10' })
  await expect(record).toBeVisible()
  await expect(warning).toHaveCount(0)
  await expect(progress).toBeVisible()

  result = loaded
  await page.clock.fastForward(2100)
  await expect(progress).toHaveCount(0)
  await expect(record).toBeVisible()
})

test('a populated zone list can recheck pending work after polling stops', async ({
  page,
}) => {
  await page.clock.install()
  const loaded = directoryPage(serverId, [zone])
  let result = {
    ...loaded,
    complete: false,
    refresh_pending: true,
    refresh_failed: true,
  }
  let posts = 0
  await page.route(directory, (route) => route.fulfill({ json: result }))
  await page.route(`**${directoryPath}/refresh`, (route) => {
    posts++
    return route.fulfill({ status: 202 })
  })
  await page.goto(zonesURL)
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  await expect(
    index.getByRole('button', { name: /example.test/ }),
  ).toBeVisible()
  const lastPoll = page.waitForResponse(`**${directoryPath}`)
  await page.clock.fastForward(31_000)
  await (await lastPoll).finished()
  const retry = index.getByRole('button', { name: 'Refresh zone list' })
  await expect(retry).toBeVisible()
  result = loaded
  await retry.click()
  await expect(retry).toHaveCount(0)
  await expect(index.getByText('Zone list refresh failed.')).toHaveCount(0)
  await expect(page.getByRole('cell', { name: '192.0.2.10' })).toBeVisible()
  expect(posts).toBe(0)
})

test('a failed connection with full access can still request a listing', async ({
  page,
}) => {
  await listServers(page, [
    { ...server, last_test_status: 'failed' },
    { ...server, id: otherServerId, role: undefined },
  ])
  await page.route(directory, (route) =>
    route.fulfill({
      json: { ...directoryPage(serverId, []), complete: false },
    }),
  )
  let requested = false
  await page.route(`**${directoryPath}/refresh`, (route) => {
    requested = route.request().method() === 'POST'
    return route.fulfill({ status: 202 })
  })
  await page.goto(zonesURL)
  await page.getByRole('button', { name: 'Refresh zone list' }).click()
  await expect.poll(() => requested).toBe(true)
})

test('keeps reachable DNS zones visible while warning about a skipped failed connection', async ({
  page,
}) => {
  let failedZoneReads = 0
  await page.route(directory, (route) =>
    route.fulfill({
      json: {
        ...directoryPage(serverId, [zone]),
        complete: false,
        refresh_pending: true,
      },
    }),
  )
  await listServers(page, [
    server,
    {
      ...server,
      id: otherServerId,
      name: 'Failed DNS',
      last_test_status: 'failed',
    },
  ])
  await page.route(`**${prefix}/servers/${otherServerId}/zones`, (route) => {
    failedZoneReads++
    return route.abort('blockedbyclient')
  })
  await page.goto(zonesURL)
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'Some server zones could not be read' }),
  ).toContainText('this list may be incomplete')
  await expect(page.getByText('192.0.2.10', { exact: true })).toBeVisible()
  expect(failedZoneReads).toBe(0)
})

function observedCounts(records: number, rrsets?: number) {
  return {
    observed_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 30 * 60_000).toISOString(),
    record_count: records,
    ...(rrsets !== undefined && { rrset_count: rrsets }),
  }
}

test('DNS and Servers share projected RRset and record totals including published key values', async ({
  page,
}) => {
  const detail = {
    ...zone,
    dnssec: true,
    rrsets: [
      address,
      {
        ...address,
        name: zoneId,
        type: 'NS',
        records: [{ content: 'ns.example.test.', disabled: false }],
      },
    ],
  }
  let signed = true
  const unsigned = {
    ...detail,
    id: 'unsigned.test.',
    name: 'unsigned.test.',
    kind: 'secondary',
    capabilities: zoneCapabilities('secondary'),
    serial: 2,
    dnssec: false,
  }
  const rows = () => [
    {
      ...detail,
      dnssec: signed,
      rrsets: [],
      ...(signed && { observed_counts: observedCounts(3, 3) }),
    },
    { ...unsigned, rrsets: [], observed_counts: observedCounts(2, 2) },
  ]
  await page.route(`**${inventoryPath}`, (route) =>
    route.fulfill({ json: { items: rows() } }),
  )
  await page.route(directory, (route) => {
    const params = new URL(route.request().url()).searchParams
    const pageData = directoryPage(serverId, rows())
    if (params.get('server_id')) expect(params.get('server_id')).toBe(serverId)
    if (params.get('kind')) pageData.items = pageData.items.slice(0, 1)
    if (params.get('search') === 'no-match') pageData.items = []
    return route.fulfill({ json: pageData })
  })
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...detail,
        dnssec: signed,
        dnssec_details: signed ? signedDetails : zone.dnssec_details,
        published_rrsets: signed ? [publishedRRset] : [],
      },
    }),
  )
  await page.route(`**${inventoryPath}/unsigned.test.`, (route) =>
    route.fulfill({ json: unsigned }),
  )
  await page.goto(serversURL)
  const signedRow = page.getByRole('row').filter({ hasText: zoneId })
  const unsignedRow = page
    .getByRole('row')
    .filter({ hasText: 'unsigned.test.' })
  await expect(signedRow.getByText('Signed', { exact: true })).toBeVisible()
  await expect(unsignedRow.getByText('Unsigned', { exact: true })).toBeVisible()
  await expect(signedRow.getByRole('cell').nth(4)).toHaveText('3')
  await expect(signedRow.getByRole('cell').nth(5)).toHaveText('3')
  await expect(unsignedRow.getByRole('cell').nth(4)).toHaveText('2')
  await expect(unsignedRow.getByRole('cell').nth(5)).toHaveText('2')
  const firstZone = page
    .getByRole('table')
    .locator('tbody tr')
    .first()
    .getByRole('cell')
    .first()
  for (const { column, ascending, descending } of [
    { column: 'Zone', ascending: zoneId, descending: 'unsigned.test.' },
    { column: 'Type', ascending: zoneId, descending: 'unsigned.test.' },
    { column: 'SOA serial', ascending: 'unsigned.test.', descending: zoneId },
    { column: 'DNSSEC', ascending: 'unsigned.test.', descending: zoneId },
  ]) {
    const heading = page.getByRole('columnheader', {
      name: column,
      exact: true,
    })
    await heading.getByRole('button', { name: column, exact: true }).click()
    await expect(heading).toHaveAttribute('aria-sort', 'ascending')
    await expect(firstZone).toHaveText(ascending)
    await heading.getByRole('button', { name: column, exact: true }).click()
    await expect(heading).toHaveAttribute('aria-sort', 'descending')
    await expect(firstZone).toHaveText(descending)
  }
  await page.route(`**${serverPath}/test`, passingProbe)
  signed = false
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(signedRow.getByText('Unsigned', { exact: true })).toBeVisible()
  await expect(signedRow.getByRole('cell').nth(4)).toHaveText('—')
  await expect(signedRow.getByRole('cell').nth(5)).toHaveText('—')
  signed = true
  await page.goto(zonesURL)
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets3')
  await expect(page.getByText('Showing 1–3 of 3 entries')).toBeVisible()
  await expect(page.getByText(publishedKey)).toBeVisible()
  await expect(page.getByRole('table').getByText('1 13 2 DIGEST')).toHaveCount(
    0,
  )
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  await expect(index.getByText('Signed', { exact: true })).toBeVisible()
  await expect(index.getByText('Unsigned', { exact: true })).toBeVisible()
  await index.getByRole('combobox', { name: 'Server', exact: true }).click()
  await page.getByRole('option', { name: 'Primary DNS', exact: true }).click()
  await index.getByRole('combobox', { name: 'Kind', exact: true }).click()
  await page.getByRole('option', { name: 'Primary', exact: true }).click()
  await index.getByRole('searchbox', { name: 'Zone search' }).fill('no-match')
  await index.getByRole('button', { name: 'Clear', exact: true }).click()
  await expect(
    page.getByRole('searchbox', { name: 'Zone search' }),
  ).toHaveValue('')
  await expect(
    index.getByRole('combobox', { name: 'Server', exact: true }),
  ).toContainText('any server')
  await expect(
    index.getByRole('combobox', { name: 'Kind', exact: true }),
  ).toContainText('any kind')
  await expect(page).not.toHaveURL(/[?&](zoneQ|serverFilter|kind)=/)
  await expect(index.getByText('2 zones', { exact: true })).toBeVisible()
})

test('Servers shows only eligible observed counts without loading zone details', async ({
  page,
}) => {
  await page.clock.install()
  const items = Array.from({ length: 22 }, (_, index) => ({
    ...zone,
    id: `zone-${String(index).padStart(2, '0')}.test.`,
    name: `zone-${String(index).padStart(2, '0')}.test.`,
    rrsets: [],
    observed_counts: index === 0 ? undefined : observedCounts(index),
  }))
  items[1]!.observed_counts = {
    ...observedCounts(0),
    observed_at: new Date(Date.now() - 31 * 60_000).toISOString(),
    expires_at: new Date(Date.now() + 20_000).toISOString(),
  }
  const detailReads: string[] = []
  await page.route(`**${inventoryPath}`, (route) =>
    route.fulfill({ json: { items } }),
  )
  await page.route(`**${inventoryPath}/*`, (route) => {
    detailReads.push(route.request().url())
    return route.fallback()
  })
  await page.goto(serversURL)
  const row = (name: string) => page.getByRole('row').filter({ hasText: name })
  const first = row('zone-00.test.')
  await expect(first.getByRole('cell').nth(4)).toHaveText('—')
  await expect(first.getByRole('cell').nth(5)).toHaveText('—')
  await expect(page.getByRole('row')).toHaveCount(21)
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  const individual = row('zone-20.test.')
  await expect(individual.getByRole('cell').nth(4)).toHaveText('—')
  await expect(individual.getByRole('cell').nth(5)).toHaveText('20')
  await expect(page.getByRole('row')).toHaveCount(3)
  await page.locator('#server-zone-search').fill('zone-01')
  const filtered = row('zone-01.test.')
  await expect(filtered.getByRole('cell').nth(5)).toHaveText('Stale 0')
  await expect(page.getByRole('row')).toHaveCount(2)
  const edit = filtered.getByRole('link', { name: 'Edit' })
  await edit.focus()
  await page.clock.fastForward(21_000)
  await expect(filtered.getByRole('cell').nth(5)).toHaveText('—')
  await page.clock.fastForward(10_000)
  await expect(edit).toBeFocused()
  expect(detailReads).toEqual([])
})

test('a refresh restores totals when signing status was missing', async ({
  page,
}) => {
  const incomplete = {
    ...zone,
    dnssec: true,
    dnssec_details: { enabled: true },
    record_inventory_incomplete: true,
  }
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [incomplete]) }),
  )
  await page.route(
    `**${zonePath}`,
    (route) => route.fulfill({ json: incomplete }),
    { times: 1 },
  )
  await page.goto(zonesURL)
  const total = page.getByText('RRsets', { exact: true }).locator('..')
  const warning = page.getByText('Record inventory incomplete')
  await expect(
    page.getByText('Signing status unknown', { exact: true }),
  ).toBeVisible()
  await expect(total).toHaveText('RRsets—')
  await expect(warning).toBeVisible()
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  const actions = await openZoneActions(page)
  await actions
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  await expect(total).toHaveText('RRsets1')
  await expect(warning).toHaveCount(0)
})

async function switchToBeta(page: Page) {
  const url = `/environments/${beta.id}/servers`
  await page.evaluate(
    (path) => window.history.pushState({ ...window.history.state }, '', path),
    url,
  )
  await expect(page).toHaveURL(url)
}

test('server editor retains its draft through a failed inventory poll and environment history change', async ({
  page,
}) => {
  await page.clock.install()
  await mockEnvironmentCatalog(page, [environment, beta])
  const pending = await holdNext(
    page,
    `**/api/v1/environments/${beta.id}/servers?*`,
  )
  await page.goto(serversURL)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Configure connection' })
  const name = dialog.getByRole('textbox', { name: 'Friendly name' })
  await name.fill('Draft connection')
  await page.route(serversRoute, failRead)
  await page.clock.fastForward(61_000)
  await expect(
    page.getByRole('heading', {
      name: 'Unable to continue',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft connection')
  await page.unroute(serversRoute, failRead)
  await page.clock.fastForward(61_000)
  await expect(
    page.getByRole('heading', {
      name: server.name,
      exact: true,
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft connection')
  await switchToBeta(page)
  const betaRead = await pending.promise
  await expect(name).toHaveValue('Draft connection')
  await betaRead.fallback()
  await expect(
    page.getByRole('heading', {
      name: 'No DNS connections configured',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft connection')
  const save = await holdNext(page, `**${serverPath}`)
  await dialog.getByRole('button', { name: 'Save connection' }).click()
  const request = await save.promise
  expect(request.request().method()).toBe('PATCH')
  expect(request.request().postDataJSON()).toEqual({ name: 'Draft connection' })
  await request.fulfill({ json: { ...server, name: 'Draft connection' } })
  await expect(dialog).toHaveCount(0)
})

test('configuration drafts close when the server or original environment role is downgraded', async ({
  page,
}) => {
  const { primary } = await watchCatalog(page)
  const environments = [environment, beta]
  await mockEnvironmentCatalog(page, environments)
  await page.goto(serversURL)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Configure connection' })
  await dialog.getByLabel('Friendly name').fill('Unsaved connection')
  primary.role = 'viewer'
  await page.clock.fastForward(61_000)
  await expect(dialog).toHaveCount(0)
  primary.role = 'owner'
  await page.clock.fastForward(61_000)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  await expect(dialog.getByLabel('Friendly name')).toHaveValue(server.name)
  await switchToBeta(page)
  await expect(
    page.getByRole('heading', {
      name: 'No DNS connections configured',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(dialog).toBeVisible()
  environments[0] = { ...environment, role: 'viewer' }
  await page.clock.fastForward(31_000)
  await expect(dialog).toHaveCount(0)
})

test('a failed retry keeps denied transfer addresses and drafts hidden until access returns', async ({
  page,
}) => {
  await page.clock.install()
  await listServers(page, [{ ...server, transfers: true }])
  const url = `**${serverPath}/relationships`
  const listener = '192.0.2.10:5353'
  await page.route(url, (route) =>
    route.fulfill({
      json: {
        revision: 'original',
        members: [],
        listeners: [listener],
        storage_confirmed: false,
      },
    }),
  )
  await page.goto(serversURL)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  await page.getByRole('tab', { name: 'Endpoints' }).click()
  await page.getByRole('button', { name: 'Edit transfer addresses' }).click()
  const draft = page.getByRole('dialog', { name: 'Transfer addresses' })
  await draft.getByLabel('Transfer addresses').fill('192.0.2.11:5353')
  await page.route(url, (route) => route.fulfill(accessDenied), { times: 1 })
  await page.clock.fastForward(61_000)
  await expect(draft).toHaveCount(0)
  await expect(page.getByText('Endpoints unavailable')).toBeVisible()
  await page.route(url, failRead, { times: 1 })
  const retry = page.getByRole('button', { name: 'Try again' })
  await retry.click()
  await expect(page.getByText(unavailable.detail)).toBeVisible()
  await expect(page.getByText(listener)).toHaveCount(0)
  await retry.click()
  await expect(page.getByText(listener)).toBeVisible()
  await expect(draft).toHaveCount(0)
})

test('temporary error titles recover on retry and preserve navigation titles', async ({
  page,
}) => {
  await mockEnvironmentCatalog(page, [environment, beta])
  await page.route(serversRoute, failRead)
  await page.route(`**${serverPath}/test`, passingProbe)
  await page.route(`**${prefix}/grants`, (route) => route.fulfill({ json: [] }))
  await page.goto(serversURL)
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Error – Izena')
  await page.unroute(serversRoute, failRead)
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: server.name, exact: true }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Servers – Izena')
  await page.route(serversRoute, failRead)
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Error – Izena')
  // Same-document navigation to another environment retains the Servers head tag.
  await switchToBeta(page)
  await expect(
    page.getByRole('heading', {
      name: 'No DNS connections configured',
    }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Servers – Izena')
  await page.goBack()
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Error – Izena')
  await page.getByRole('link', { name: 'Access', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'Access', exact: true }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Access – Izena')
  await expect(page.locator('head title')).toHaveCount(1)
})

test('DNS keeps the reported inventory flag and uses live signing in the inspector', async ({
  page,
}) => {
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...zone,
        dnssec_details: {
          ...signedDetails,
          enabled: false,
          keys_complete: false,
        },
        published_rrsets: [
          {
            ...publishedRRset,
            records: [publishedKey, '256 3 13 published-zsk'],
          },
        ],
        rrsets: [
          {
            ...address,
            name: zoneId,
            type: 'DNSKEY',
            records: [{ content: publishedKey, disabled: false }],
          },
          {
            ...address,
            name: `delegated.${zoneId}`,
            type: 'DNSKEY',
            records: [{ content: '257 3 13 child-key', disabled: false }],
          },
          {
            name: `delegated.${zoneId}`,
            type: 'DS',
            ttl: 300,
            records: [{ content: '2 13 2 DELEGATION', disabled: false }],
            comments: [],
          },
        ],
      },
    }),
  )
  await page.goto(zonesURL)
  await expect(
    page.getByText('Signing still active', { exact: true }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('navigation', { name: 'DNS zones' })
      .getByText('Unsigned', { exact: true }),
  ).toBeVisible()
  const table = page.getByRole('table')
  await expect(table.getByText(publishedKey, { exact: true })).toBeVisible()
  await expect(table.getByText('256 3 13 published-zsk')).toBeVisible()
  await expect(table.getByText('257 3 13 child-key')).toBeVisible()
  await expect(
    page.getByText('2 13 2 DELEGATION', { exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('table').getByText('1 13 2 DIGEST')).toHaveCount(
    0,
  )
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets4')
  await expect(page.getByText('Showing 1–4 of 4 entries')).toBeVisible()
  await page.getByRole('button', { name: 'View DNSSEC details' }).click()
  const details = page.getByRole('dialog')
  await expect(
    details.getByText('Public key inventory is incomplete.'),
  ).toBeVisible()
  await expect(details.getByText('Parent delegation')).toBeVisible()
  await expect(details.getByText('DIGEST', { exact: true })).toBeVisible()
})

test('DNS discards cached signing metadata after readback fails and recovers without a reload', async ({
  page,
}) => {
  let metadataUnavailable = false
  // The detail read can become newer than the index's signing flag.
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...zone,
        ...(metadataUnavailable
          ? { dnssec_details: undefined, record_inventory_incomplete: true }
          : {
              dnssec: true,
              dnssec_details: signedDetails,
              published_rrsets: [publishedRRset],
            }),
      },
    }),
  )
  await page.route(`**${zonePath}/dnssec`, (route) => {
    expect(route.request().method()).toBe('PUT')
    expect(route.request().headers()['izena-expected-version']).toBe(
      zone.zone_context,
    )
    expect(route.request().postDataJSON()).toEqual({ enabled: false })
    metadataUnavailable = true
    return route.fulfill({ json: zone.dnssec_details })
  })
  await page.goto(zonesURL)
  await expect(page.getByText(publishedKey)).toBeVisible()
  await page
    .getByRole('button', { name: 'Disable DNSSEC', exact: true })
    .click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Disable DNSSEC', exact: true })
    .click()
  await expect(page.getByText('DNSSEC state unavailable.')).toBeVisible()
  await expect(page.getByText(publishedKey)).toHaveCount(0)
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Record inventory incomplete')).toBeVisible()
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets—')
  await expect(
    page.getByRole('button', { name: 'Disable DNSSEC' }),
  ).toHaveCount(0)
  metadataUnavailable = false
  const retry = page.waitForRequest(
    (request) => new URL(request.url()).pathname === zonePath,
  )
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  expect((await retry).headers()['izena-allow-cached']).toBeUndefined()
  await expect(page.getByText(publishedKey)).toBeVisible()
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets2')
})

test('Servers and DNS share one connection section with recoverable check failures', async ({
  page,
}) => {
  let failure = true
  await page.route(`**${serverPath}/test`, (route) =>
    failure
      ? route.abort('failed')
      : route.fulfill({
          json: {
            status: 'passed',
            code: 'ok',
            detail: 'Authoritative API responded',
            daemon_type: 'Authoritative',
            version: '5.0',
          },
        }),
  )
  await page.goto(serversURL)
  const inspector = page.getByRole('complementary')
  const connection = inspector.locator('section').first()
  const heading = connection.getByRole('heading', {
    name: 'Server connection',
    exact: true,
  })
  await expect(heading).toBeVisible()
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(connection.getByRole('alert')).toContainText(
    'Connection test failed',
  )
  await expect(page.getByRole('status')).toBeEmpty()
  failure = false
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(page.getByRole('status')).toContainText('Connection passed')
  await expect(connection.getByRole('alert')).toHaveCount(0)
  await expect(connection.getByText('Reachable', { exact: true })).toBeVisible()
  await expect(
    connection.getByText('Last check', { exact: true }),
  ).toBeVisible()
  const serverConnection = await connection.innerText()
  await page.goto(zonesURL)
  await expect(heading).toBeVisible()
  await expect(connection).toHaveText(serverConnection, { useInnerText: true })
})

test('signing out clears connection feedback before its notification expires', async ({
  page,
}) => {
  await page.clock.install()
  await page.route(`**${serverPath}/test`, passingProbe)
  await page.route('**/auth/logout', (route) => route.fulfill({ status: 204 }))
  await page.goto(serversURL)
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(page.getByRole('status')).toContainText('Connection passed')
  await expect(page.getByRole('status')).toContainText(server.name)
  await page.clock.pauseAt(await page.evaluate(() => Date.now() + 100))

  await page.getByRole('button', { name: 'Open session menu' }).click()
  await page.getByRole('button', { name: 'Sign out', exact: true }).click()
  await expect(page).toHaveURL(/\/session\/ended/)
  await expect(page.getByRole('link', { name: 'Sign in again' })).toBeVisible()
  await expect(page.getByRole('status')).toBeEmpty()
})

test('completion feedback keeps long resource names and its close action within the mobile viewport', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await listServers(page, [{ ...server, name: 'a'.repeat(200) }])
  await page.route(`**${serverPath}/test`, passingProbe)
  await page.goto(serversURL)
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  const toast = page.getByRole('status')
  await expect(toast).toContainText('Connection passed')
  const bounds = await toast.evaluate((element) => ({
    width: element.clientWidth,
    content: element.scrollWidth,
  }))
  expect(bounds.content).toBeLessThanOrEqual(bounds.width)
  await expect(toast.getByRole('button', { name: 'Close' })).toBeInViewport({
    ratio: 1,
  })
})

test('long zone names do not overflow the mobile inspector action', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 812 })
  const longZone = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.`
  const detail = {
    ...zone,
    id: longZone,
    name: longZone,
    rrsets: [{ ...address, name: longZone }],
  }
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [detail]) }),
  )
  await page.route(`**${inventoryPath}/${longZone}`, (route) =>
    route.fulfill({ json: detail }),
  )
  await page.goto(zonesURL)
  const action = page.getByRole('button', { name: 'Delete zone', exact: true })
  await action.scrollIntoViewIfNeeded()
  const bounds = await action.evaluate((element) => ({
    width: element.clientWidth,
    content: element.scrollWidth,
  }))
  expect(bounds.content).toBeLessThanOrEqual(bounds.width)
})

test('downloads the selected zone as a BIND file', async ({ page }) => {
  await page.goto(zonesURL)
  const downloaded = page.waitForEvent('download')
  const actions = await openZoneActions(page)
  await actions.getByRole('button', { name: 'Export BIND' }).click()
  await page.getByRole('button', { name: 'Download .zone' }).click()
  const path = await (await downloaded).path()
  expect(path).not.toBeNull()
  expect(await readFile(path!, 'utf8')).toContain('IN\tA\t192.0.2.10')
})

test('keeps the zone index through loading, a failed read and retry', async ({
  page,
}) => {
  await page.route(`**${zonePath}`, failRead)
  const first = await holdNext(page, `**${zonePath}`)
  await page.goto(zonesURL)
  const index = page.getByRole('button', { name: /example.test.*Primary DNS/ })
  const empty = page.getByText('The provider reports no RRsets in this zone.')
  const actions = page.getByRole('button', { name: 'More actions' })
  await expect(page.getByText('Reading zone details…')).toBeVisible()
  await expect(index).toBeVisible()
  await expect(empty).toHaveCount(0)
  await expect(actions).toHaveCount(0)
  await failRead(await first.promise)
  await expect(page.getByText('Zone details could not be read')).toBeVisible()
  await expect(index).toBeVisible()
  await expect(empty).toHaveCount(0)
  await expect(actions).toHaveCount(0)
  await page.unroute(`**${zonePath}`, failRead)
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  await expect(actions).toBeEnabled()
})

test('workbench reads only the selected zone and moves on after deleting it', async ({
  page,
}) => {
  const other = {
    ...otherZone,
    rrsets: [
      {
        ...address,
        name: 'www.other.test.',
        records: [{ content: '192.0.2.20', disabled: false }],
      },
    ],
  }
  let deleted = false
  let otherReads = 0
  await page.route(directory, (route) =>
    route.fulfill({
      json: directoryPage(serverId, deleted ? [other] : [zone, other]),
    }),
  )
  await page.route(`**${zonePath}`, (route) => {
    if (route.request().method() === 'DELETE') {
      expect(route.request().headers()['izena-expected-version']).toBe(
        zone.zone_context,
      )
      deleted = true
      return route.fulfill({ status: 204 })
    }
    return route.fulfill({ json: zone })
  })
  await page.route(`**${otherZonePath}`, (route) => {
    otherReads++
    return route.fulfill({ json: other })
  })
  await page.goto(zonesURL)
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  expect(otherReads).toBe(0)
  await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Delete zone', exact: true })
    .click()
  await expect(
    page.getByRole('cell', { name: '192.0.2.20', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toHaveCount(0)
  expect(otherReads).toBeGreaterThan(0)
})

test('a stopped zone deletion keeps the grants warning after access changes', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(zonesURL)
  const dialog = page.getByRole('dialog')
  await page.getByRole('button', { name: 'Delete zone' }).click()
  const pending = await holdZoneDelete(page)
  await dialog.getByRole('button', { name: 'Delete zone' }).click()
  const request = await pending.promise
  await poll('scope_revision')
  await expect(dialog).toContainText('Access to the original target changed')
  await request.fulfill({
    status: 429,
    json: {
      ...unavailable,
      status: 429,
      code: 'provider_rate_limited',
      zone_grants_removed: true,
      detail: `Private detail for ${zoneId}`,
    },
  })
  await expect(dialog).toContainText('Selected zone grants were removed.')
  await expect(dialog).toContainText('provider declined the request')
  await expect(dialog).not.toContainText('Private detail')
  await expect(dialog).not.toContainText(zoneId)
})

test('restoring access never brings back a submitted delete’s private detail', async ({
  page,
}) => {
  const { primary, items } = await watchCatalog(page)
  const detail = `The DNS provider could not confirm deletion of ${zoneId}`
  await page.route(`**${zonePath}`, (route) =>
    route.request().method() === 'DELETE'
      ? route.fulfill({
          status: 502,
          json: { ...timedOut, status: 502, detail },
        })
      : route.fallback(),
  )
  await page.goto(zonesURL)
  const dialog = page.getByRole('dialog')
  await page.getByRole('button', { name: 'Delete zone' }).click()
  await dialog.getByRole('button', { name: 'Delete zone' }).click()
  await expect(dialog).toContainText(detail)
  items.pop()
  await page.clock.fastForward(61_000)
  await expect(dialog).toContainText('Access to the original target changed')
  await expect(dialog).not.toContainText(zoneId)
  items.push(primary)
  await page.clock.fastForward(61_000)
  await expect(page.getByText('192.0.2.10')).toBeAttached()
  await expect(dialog).not.toContainText(zoneId)
  await expect(dialog).toContainText(
    'Refresh the zone list before trying again.',
  )
  await expect(dialog.getByRole('button', { name: 'Submitted' })).toBeDisabled()
})

test('only the latest inventory read can seed a new RRset editor', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(zonesURL)
  const edit = page.getByRole('button', { name: 'Edit', exact: true })
  await expect(edit).toBeVisible()
  const slow = await holdNext(page, `**${zonePath}`)
  await poll()
  await expect(page.getByText('Reading zone details…')).toBeVisible()
  await expect(edit).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Del', exact: true }),
  ).toHaveCount(0)
  const latest = structuredClone(zone)
  latest.rrsets[0]!.records[0]!.content = '192.0.2.33'
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: latest }))
  await poll()
  await expect(page.getByRole('cell', { name: '192.0.2.33' })).toBeVisible()
  await (await slow.promise).fulfill({ json: zone })
  await edit.click()
  await expect(page.getByLabel('IPv4 address', { exact: true })).toHaveValue(
    '192.0.2.33',
  )
})

for (const control of ['View DNSSEC details', 'Del']) {
  test(`an inventory update expires ${control} even if the new read fails`, async ({
    page,
  }) => {
    const { poll } = await watchCatalog(page)
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({
        json: { ...zone, dnssec: true, dnssec_details: signedDetails },
      }),
    )
    await page.goto(zonesURL)
    await page.getByRole('button', { name: control, exact: true }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toBeVisible()
    await page.route(`**${zonePath}`, failRead)
    await poll()
    await expect(page.getByText('Zone details could not be read')).toBeVisible()
    await expect(dialog).toHaveCount(0)
    const remove = page.getByRole('button', { name: 'Del', exact: true })
    await expect(remove).toHaveCount(0)
    await page.unroute(`**${zonePath}`, failRead)
    await page.getByRole('button', { name: 'Try again' }).click()
    await expect(remove).toBeVisible()
    await expect(dialog).toHaveCount(0)
  })
}

for (const [change, result] of [
  ['inventory_revision', 'stopped'],
  ['inventory_revision', 'interrupted'],
  ['scope_revision', 'success'],
  ['scope_revision', 'timeout'],
  ['scope_revision', 'stopped'],
] as const) {
  test(`submitted RRset deletion reports ${result} across ${change}`, async ({
    page,
  }) => {
    const { poll } = await watchCatalog(page)
    const pending = Promise.withResolvers<Route>()
    let deletes = 0
    await page.route(`**${zonePath}/rrsets?*`, (route) => {
      deletes++
      pending.resolve(route)
    })
    await page.goto(zonesURL)
    const dialog = page.getByRole('dialog')
    await page.getByRole('button', { name: 'Del', exact: true }).click()
    await dialog.getByRole('button', { name: 'Delete RRset' }).click()
    const request = await pending.promise
    await poll(change)
    await expect(
      dialog.getByRole('button', { name: 'Deleting…' }),
    ).toBeDisabled()
    if (change === 'scope_revision') {
      await expect(dialog).toContainText(
        'Access to the original target changed',
      )
      await expect(dialog).not.toContainText(zoneId)
      await expect(dialog).not.toContainText(server.name)
    }
    if (result === 'success') {
      await request.fulfill({ status: 204 })
      await expect(dialog).toHaveCount(0)
      await expect(page.getByText('DNS request completed')).toBeVisible()
    } else {
      if (result === 'interrupted') await request.abort('failed')
      else {
        const problem = result === 'stopped' ? notDispatched : timedOut
        const detail =
          change === 'scope_revision'
            ? `Private detail for ${zoneId}`
            : problem.detail
        await request.fulfill({
          status: problem.status,
          json: { ...problem, detail },
        })
        await expect(dialog).toContainText(problem.detail)
        if (change === 'scope_revision')
          await expect(dialog).not.toContainText(detail)
      }
      const alert = dialog.getByRole('alert')
      await expect(alert).toContainText('Request failed')
      if (result === 'stopped')
        await expect(alert).not.toContainText('may have taken effect')
      else
        await expect(alert).toContainText(
          'The change may have taken effect. Refresh the zone before trying again.',
        )
      await expect(alert).not.toContainText('Try again shortly')
      await expect(
        dialog.getByRole('button', { name: /Delete RRset|Submitted/ }),
      ).toBeDisabled()
    }
    expect(deletes).toBe(1)
  })
}

test('Back to Servers retains the outcome of an in-flight RRset deletion', async ({
  page,
}) => {
  const pending = await holdNext(page, `**${zonePath}/rrsets?*`)
  await page.goto(serversURL)
  await page.getByRole('link', { name: 'DNS', exact: true }).click()
  await page.getByRole('button', { name: 'Del', exact: true }).click()
  await page.getByRole('button', { name: 'Delete RRset' }).click()
  const request = await pending.promise
  await page.goBack()
  await expect(page).toHaveTitle('Servers – Izena')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await request.fulfill({ status: 504, json: timedOut })
  const notice = page
    .getByRole('status')
    .filter({ hasText: 'DNS request failed' })
  await expect(notice).toContainText('Refresh the zone before trying again.')
  await expect(notice).not.toContainText(zoneId)
})

test('new zone draft follows the chosen connection when another loses scope', async ({
  page,
}) => {
  const { primary, other } = await watchServerPair(page, 'Backup DNS')
  await page.route(directory, (route) => {
    const result = directoryPage(serverId, [zone])
    result.items.push(...directoryPage(other.id, [zone]).items)
    return route.fulfill({ json: result })
  })
  await page.goto(zonesURL)
  await expect(page.getByText('2 zones', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: '+ New zone' }).click()
  const picker = page.getByRole('combobox', { name: 'DNS connection' })
  await picker.click()
  await page.getByRole('option', { name: other.name }).click()
  await page.getByLabel('Zone name').fill('draft.test')
  const reread = page.waitForRequest((request) =>
    directory(new URL(request.url())),
  )
  primary.scope_revision = 'changed'
  await page.clock.fastForward(61_000)
  await reread
  await expect(page.getByLabel('Zone name')).toHaveValue('draft.test')
  await picker.click()
  await expect(page.getByRole('option')).toHaveCount(1)
  await expect(
    page.getByRole('option', { name: other.name, selected: true }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  const create = await holdNext(page, `**${prefix}/servers/${other.id}/zones`)
  await page.getByRole('button', { name: 'Create zone' }).click()
  const request = await create.promise
  other.scope_revision = 'changed'
  await page.clock.fastForward(61_000)
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await request.abort('failed')
  await expect(
    page.getByText(/Refresh the zone list before trying again/),
  ).toBeVisible()
})

for (const outcome of ['success', 'unknown']) {
  test(`late RRset ${outcome} leaves a replacement draft intact`, async ({
    page,
  }) => {
    const { poll } = await watchCatalog(page)
    const write = await holdNext(page, `**${zonePath}/rrsets`)
    await page.goto(zonesURL)
    const draft = await editAddress(page, '192.0.2.27')
    await page.getByRole('button', { name: 'Replace RRset' }).click()
    const request = await write.promise
    await page.route(`**${zonePath}`, (route) => route.fulfill(accessDenied), {
      times: 1,
    })
    await poll('scope_revision')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await poll('scope_revision')
    await editAddress(page, '192.0.2.99')
    if (outcome === 'success') await request.fulfill({ json: address })
    else
      await request.fulfill({
        status: 502,
        json: { ...timedOut, status: 502, detail: 'Private diagnostic' },
      })
    const notice = page.getByRole('status').filter({ hasText: 'DNS request' })
    await expect(notice).toContainText(
      outcome === 'success'
        ? 'DNS request completed'
        : 'Refresh the zone before trying again.',
    )
    await expect(page.getByText('Private diagnostic')).toHaveCount(0)
    await notice.getByRole('button', { name: 'Close' }).click()
    await expect(notice).toHaveCount(0)
    await expect(draft).toHaveValue('192.0.2.99')
  })
}

test('a draft stays read-only across pending deletion and recreation under the same ID', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(zonesURL)
  await editAddress(page, '192.0.2.27')
  const save = page.getByRole('button', { name: 'Replace RRset' })
  await expect(save).toBeEnabled()
  let context: string | undefined
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: { ...zone, zone_context: context, serial: context ? 8888 : 7777 },
    }),
  )
  await poll()
  await expect(page.getByText('7777', { exact: true })).toBeVisible()
  await expect(save).toBeDisabled()
  await expect(
    page.getByText('Reopen the zone', { exact: false }),
  ).toBeVisible()
  context = 'D'.repeat(43)
  await poll()
  await expect(page.getByText('8888', { exact: true })).toBeVisible()
  await expect(save).toBeDisabled()
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(save).toBeEnabled()
  await expect(page.getByLabel('IPv4 address', { exact: true })).toHaveValue(
    '192.0.2.10',
  )
})

async function publishConcurrentEdit(page: Page, poll: () => Promise<void>) {
  const latest = {
    ...address,
    resource_version: 'C'.repeat(43),
    records: [{ content: '192.0.2.88', disabled: false }],
  }
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: { ...zone, rrsets: [latest] } }),
  )
  await poll()
  await expect(page.getByText('DNS data changed')).toBeVisible()
}

test('an oversized patch needs explicit replacement with the original version', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  const methods: string[] = []
  await page.route(`**${zonePath}/rrsets`, (route) => {
    const request = route.request()
    methods.push(request.method())
    const patch = request.method() === 'PATCH'
    if (!patch) {
      expect(request.headers()['izena-expected-version']).toBe(
        address.resource_version,
      )
      expect(request.postDataJSON().records).toEqual([
        { content: '192.0.2.27' },
      ])
    }
    const status = patch ? 413 : 409
    const code = patch ? 'rrset_patch_too_large' : 'dns_version_mismatch'
    return route.fulfill({ status, json: { ...unavailable, status, code } })
  })
  await page.goto(zonesURL)
  const draft = await editAddress(page, '192.0.2.27')
  await page.getByRole('button', { name: 'Replace RRset' }).click()
  const replace = page.getByRole('button', { name: 'Replace full RRset' })
  await expect(replace).toBeEnabled()
  await draft.press('Enter')
  await publishConcurrentEdit(page, poll)
  expect(methods).toEqual(['PATCH'])
  await replace.click()
  await expect(
    page.getByRole('region', { name: 'Current DNS data' }),
  ).toContainText('192.0.2.88')
  await expect(draft).toHaveValue('192.0.2.27')
  expect(methods).toEqual(['PATCH', 'PUT'])
})

test('a refresh never attaches a newer version to a pending member edit', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(selectedZoneURL)
  const draft = await editAddress(page, '192.0.2.27')
  await publishConcurrentEdit(page, poll)
  await page.route(`**${zonePath}/rrsets`, (route) => {
    expect(route.request().method()).toBe('PATCH')
    expect(route.request().headers()['izena-expected-version']).toBe(
      address.resource_version,
    )
    expect(route.request().postDataJSON()).toMatchObject({
      base: address,
      changes: [
        {
          original: address.records[0],
          replacement: { content: '192.0.2.27' },
        },
      ],
    })
    return route.fulfill({
      status: 409,
      json: {
        status: 409,
        title: 'Conflict',
        code: 'dns_member_conflict',
        detail: 'The changes overlap another edit.',
        errors: [],
      },
    })
  })
  await page.getByRole('button', { name: 'Replace RRset' }).click()
  await expect(page.getByRole('dialog')).toContainText(
    'The changes overlap another edit.',
  )
  await expect(
    page.getByRole('region', { name: 'Current DNS data' }),
  ).toContainText('192.0.2.88')
  await expect(draft).toHaveValue('192.0.2.27')
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  await expect(draft).toHaveValue('192.0.2.88')
})

for (const action of ['RRset deletion', 'NOTIFY']) {
  test(`a throttled ${action} can be retried without a background provider read`, async ({
    page,
  }) => {
    await watchCatalog(page)
    await page.goto(zonesURL)
    const notify = action === 'NOTIFY'
    const actions = notify ? await openZoneActions(page) : page
    await actions
      .getByRole('button', {
        name: notify ? 'Notify servers' : 'Del',
        exact: true,
      })
      .click()
    const confirm = page
      .getByRole('dialog')
      .getByRole('button', { name: notify ? 'Send NOTIFY' : 'Delete RRset' })
    let refreshes = 0
    let zoneReads = 0
    let submissions = 0
    await page.route(`**${directoryPath}/refresh`, (route) => {
      refreshes++
      return route.fallback()
    })
    await page.route(`**${zonePath}`, (route) => {
      zoneReads++
      if (submissions === 2) return route.fallback()
      return route.fulfill({
        status: 503,
        json: { ...unavailable, code: 'provider_busy' },
      })
    })
    await page.route(
      `**${zonePath}/${notify ? 'actions/notify' : 'rrsets?*'}`,
      (route) => {
        submissions++
        return submissions === 1
          ? route.fulfill({
              status: 429,
              headers: { 'Retry-After': '45' },
              json: {
                ...unavailable,
                status: 429,
                code: 'provider_rate_limited',
                detail: 'Provider throttled the request.',
              },
            })
          : route.fulfill({ status: 204 })
      },
    )
    await confirm.click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toContainText('Provider throttled')
    await expect(
      dialog.getByRole('heading', {
        name: notify ? 'Send NOTIFY?' : 'Delete RRset?',
      }),
    ).toBeVisible()
    await expect(
      dialog.getByRole('heading', { name: 'Request failed' }),
    ).toBeVisible()
    await expect(
      dialog.getByRole('button', { name: 'Cancel', exact: true }),
    ).toBeEnabled()
    await page.clock.fastForward(48000)
    await expect(confirm).toBeEnabled()
    expect([refreshes + zoneReads, submissions]).toEqual([0, 1])
    await confirm.click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    expect(submissions).toBe(2)
    await expect.poll(() => zoneReads).toBeGreaterThan(0)
  })
}

test('a denied save keeps a readable draft until loss of access is confirmed', async ({
  page,
}) => {
  await watchCatalog(page)
  await page.goto(zonesURL)
  const draft = await editAddress(page, '192.0.2.27')
  const dialog = page.getByRole('dialog')
  await page.route(`**${zonePath}/rrsets`, (route) =>
    route.fulfill(accessDenied),
  )
  const save = dialog.getByRole('button', { name: 'Replace RRset' })
  await save.click()
  await expect(dialog).toContainText('Access denied.')
  await expect(draft).toHaveValue('192.0.2.27')
  await page.route(`**${zonePath}`, (route) => route.fulfill(accessDenied))
  await save.click()
  await expect(dialog).toHaveCount(0)
})

test('keeps a DNS draft through timeout and inventory updates until exact access is lost', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.route(`**${zonePath}/rrsets`, (route) =>
    route.fulfill({ status: 504, json: timedOut }),
  )
  await page.goto(selectedZoneURL)
  const draft = await editAddress(page, '192.0.2.27')
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Replace RRset' }).click()
  await expect(dialog).toContainText(timedOut.detail)
  await expect(dialog).toContainText('Refresh the zone before trying again.')
  await poll()
  await expect(dialog.getByText('DNS data changed')).toBeVisible()
  await expect(draft).toHaveValue('192.0.2.27')
  await page.route(`**${zonePath}`, (route) => route.fulfill(accessDenied))
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, []) }),
  )
  await poll('scope_revision')
  await expect(dialog).toHaveCount(0)
  await expect(page).not.toHaveURL(/zone=example/)
})

test('rechecks the selected zone without losing its draft when a sibling grant is removed', async ({
  page,
}) => {
  const { primary, poll } = await watchCatalog(page)
  const other = { ...zone, id: 'blue.test.', name: 'blue.test.' }
  const selected = { ...zone, role: 'operator' }
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: selected }),
  )
  await page.route(directory, (route) =>
    route.fulfill({
      json: directoryPage(
        serverId,
        primary.scope_revision === 'owner' ? [other, selected] : [selected],
      ),
    }),
  )
  await page.goto(selectedZoneURL)
  const sibling = page.getByText(other.name, { exact: true })
  await expect(sibling).toBeVisible()
  const draft = await editAddress(page, '192.0.2.27')
  const check = await holdNext(page, `**${zonePath}`)
  await poll('scope_revision')
  await expect(page.getByText('Checking zone access')).toBeVisible()
  await expect(draft).toHaveCount(0)
  await expect(page.getByText('192.0.2.10')).toHaveCount(0)
  await expect(sibling).toHaveCount(0)
  await (await check.promise).fulfill({ json: selected })
  await expect(draft).toHaveValue('192.0.2.27')
  await expect(page).toHaveURL(/zone=example/)
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: { ...selected, role: 'viewer' } }),
  )
  await poll('scope_revision')
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByRole('cell', { name: '192.0.2.10' })).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Edit', exact: true }),
  ).toHaveCount(0)
})

test('a dirty RRset editor preserves its original zone across browser Back', async ({
  page,
}) => {
  const other = {
    ...otherZone,
    rrsets: [
      {
        ...address,
        resource_version: 'C'.repeat(43),
        name: otherZone.name,
        type: 'NS',
        records: [{ content: 'ns.original.test.', disabled: false }],
      },
    ],
  }
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [zone, other]) }),
  )
  await page.route(`**${otherZonePath}`, (route) =>
    route.fulfill({ json: other }),
  )
  const originalRead = Promise.withResolvers<void>()
  await page.route(`**${zonePath}`, async (route) => {
    await originalRead.promise
    await route.fallback()
  })
  await page.goto(selectedZoneURL)
  await page.getByRole('button', { name: /other.test.*Primary DNS/ }).click()
  await expect(
    page.getByRole('heading', { name: other.name, exact: true }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const dialog = page.getByRole('dialog')
  const nameserver = dialog.getByRole('textbox', {
    name: 'Nameserver',
    exact: true,
  })
  await nameserver.fill('ns.changed.test.')
  await page.goBack()
  await expect(page).toHaveURL(new RegExp(`zone=${zoneId}`))
  await expect(nameserver).toHaveValue('ns.changed.test.')
  await expect(dialog.getByRole('heading')).toContainText(other.name)
  await expect(page.getByText('Reading zone details…')).toBeAttached()
  const saving = await holdNext(page, '**/rrsets')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  const save = await saving.promise
  expect(new URL(save.request().url()).pathname).toBe(`${otherZonePath}/rrsets`)
  expect(save.request().postDataJSON()).toMatchObject({
    name: other.name,
    records: [{ content: 'ns.changed.test.' }],
  })
  await save.fulfill({ json: other.rrsets[0] })
  await expect(dialog).toHaveCount(0)
  originalRead.resolve()
})

test('zone confirmation stays bound while history changes and a delete is pending', async ({
  page,
}) => {
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [zone, otherZone]) }),
  )
  await page.route(`**${otherZonePath}`, (route) =>
    route.fulfill({ json: otherZone }),
  )
  await page.goto(selectedZoneURL)
  await page.getByRole('button', { name: /other.test.*Primary DNS/ }).click()
  await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('heading')).toHaveText('Delete other.test.?')
  const pending = await holdZoneDelete(page, otherZonePath)
  await dialog.getByRole('button', { name: 'Delete zone', exact: true }).click()
  const removal = await pending.promise
  await page.goBack()
  await expect(dialog.getByRole('button', { name: 'Deleting…' })).toBeDisabled()
  await removal.fulfill({ status: 204 })
  await expect(dialog).toHaveCount(0)
  await expect(page).toHaveURL(new RegExp(`zone=${zoneId}`))
  const deletes = (await page.requests()).filter(
    (request) => request.method() === 'DELETE',
  )
  expect(deletes).toHaveLength(1)
})

test('a failed retry cannot restore records after an exact zone disappears', async ({
  page,
}) => {
  await page.goto(selectedZoneURL)
  const record = page.getByText('192.0.2.10', { exact: true })
  await expect(record).toBeVisible()
  await page.route(
    `**${zonePath}`,
    (route) =>
      route.fulfill({
        status: 404,
        json: { ...unavailable, status: 404, code: 'zone_not_found' },
      }),
    { times: 1 },
  )
  const actions = await openZoneActions(page)
  await actions
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  const retry = page.getByRole('button', { name: 'Try again' })
  await expect(page.getByText('Zone is not available')).toBeVisible()
  const busy = (route: Route) =>
    route.fulfill({
      status: 503,
      json: { ...unavailable, code: 'zone_read_busy' },
    })
  await page.route(`**${zonePath}`, busy)
  const failed = page.waitForResponse(`**${zonePath}`)
  await retry.click()
  await (await failed).finished()
  await expect(retry).toBeVisible()
  await expect(record).toHaveCount(0)
  await page
    .getByRole('navigation', { name: 'Primary navigation' })
    .getByRole('link', { name: 'Servers', exact: true })
    .click()
  await expect(
    page.getByRole('heading', { name: server.name, exact: true }),
  ).toBeVisible()
  await page.goBack()
  await expect(retry).toBeVisible()
  await expect(record).toHaveCount(0)
  await page.unroute(`**${zonePath}`, busy)
  await retry.click()
  await expect(record).toBeVisible()
})

test('explicit unavailable zone never falls back to another zone', async ({
  page,
}) => {
  await page.route(`**${inventoryPath}/missing.test.`, (route) =>
    route.fulfill({ status: 404, json: { ...unavailable, status: 404 } }),
  )
  await page.goto(`${zonesURL}?server=${serverId}&zone=missing.test.`)
  await expect(
    page.getByRole('heading', { name: 'Zone is not available' }),
  ).toBeVisible()
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toHaveCount(0)
  await expect(page.getByRole('button', { name: '+ RRset' })).toHaveCount(0)
  await page.getByRole('button', { name: /example.test.*Primary DNS/ }).click()
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
})

test('opens a zone outside the first page and retries continuation without dropping loaded zones', async ({
  page,
}) => {
  const cursor = 'next/+?='
  const nextZone = {
    ...zone,
    id: 'outside/zone?1',
    name: 'outside.test.',
    rrsets: [],
    capabilities: { ...zone.capabilities, delete_zone: false },
  }
  const cursors: (string | null)[] = []
  await page.route(directory, (route) => {
    const received = new URL(route.request().url()).searchParams.get('cursor')
    cursors.push(received)
    if (received === null)
      return route.fulfill({
        json: { ...directoryPage(serverId, [zone]), next_cursor: cursor },
      })
    expect(received).toBe(cursor)
    return cursors.length === 2
      ? route.fulfill({ json: unavailable, status: 503 })
      : route.fulfill({ json: directoryPage(serverId, [nextZone]) })
  })
  await page.route(
    `**${inventoryPath}/${encodeURIComponent(nextZone.id)}`,
    (route) => route.fulfill({ json: nextZone }),
  )
  await page.goto(
    `${zonesURL}?server=${serverId}&zone=${encodeURIComponent(nextZone.id)}`,
  )
  await expect(
    page.getByRole('heading', { name: nextZone.name, exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Delete zone', exact: true }),
  ).toHaveCount(0)
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  await expect(
    index.getByRole('button', { name: /example.test.*Primary DNS/ }),
  ).toBeVisible()
  expect(cursors).toEqual([null])
  await index.getByRole('button', { name: 'Load more zones' }).click()
  await expect(index.getByRole('alert')).toHaveText(
    'More zones could not be loaded.',
  )
  await expect(
    index.getByRole('button', { name: /example.test.*Primary DNS/ }),
  ).toBeVisible()
  await index.getByRole('button', { name: 'Retry loading more zones' }).click()
  await expect(
    index.getByRole('button', { name: /outside.test.*Primary DNS/ }),
  ).toBeVisible()
  await expect(
    index.getByRole('button', { name: 'Load more zones' }),
  ).toHaveCount(0)
  expect(cursors).toEqual([null, cursor, cursor])
})

test('shows the loaded zone count and keeps continuation available with a local filter on Servers', async ({
  page,
}) => {
  const nextZone = {
    ...zone,
    id: 'later.test.',
    name: 'later.test.',
    rrsets: [],
  }
  const cursors: (string | null)[] = []
  await page.route(
    (url) => url.pathname === inventoryPath,
    (route) => {
      const cursor = new URL(route.request().url()).searchParams.get('cursor')
      cursors.push(cursor)
      return route.fulfill({
        json:
          cursor === 'next'
            ? { items: [nextZone] }
            : { items: [zone], next_cursor: 'next' },
      })
    },
  )
  await page.goto(`${serversURL}?server=${serverId}`)
  await expect(page.getByText('Zones loaded', { exact: true })).toBeVisible()
  await page.locator('#server-zone-search').fill('later')
  await expect(
    page.getByText('No loaded zones match the current filters.'),
  ).toBeVisible()
  expect(cursors).toEqual([null])
  await page.getByRole('button', { name: 'Load more zones' }).click()
  await expect(
    page.getByRole('cell', { name: nextZone.name, exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Zones loaded', { exact: true })).toHaveCount(0)
  expect(cursors).toEqual([null, 'next'])
})

test('refresh reads zone details and audit with the complete server and zone identity during a pending directory refresh', async ({
  page,
}) => {
  await page.route(directory, (route) =>
    route.fulfill({
      json: { ...directoryPage(serverId, [zone]), refresh_pending: true },
    }),
  )
  const reads: (string | undefined)[] = []
  let directoryPosts = 0
  page.on('request', (request) => {
    const { pathname } = new URL(request.url())
    if (pathname === zonePath)
      reads.push(request.headers()['izena-allow-cached'])
    if (pathname === `${directoryPath}/refresh`) directoryPosts++
  })
  await page.goto(zonesURL)
  await expect(
    page.getByRole('button', { name: 'Secure zone', exact: true }),
  ).toBeVisible()
  const actions = await openZoneActions(page)
  const refresh = actions.getByRole('button', {
    name: 'Refresh zone',
    exact: true,
  })
  await expect(refresh).toBeEnabled()
  expect(reads).toEqual(['true'])
  const liveRead = await holdNext(page, `**${zonePath}`)
  const audit = page.waitForRequest((request) => {
    const url = new URL(request.url())
    return (
      url.pathname === `${prefix}/audit-events` &&
      url.searchParams.get('server_id') === serverId &&
      url.searchParams.get('zone_id') === zoneId
    )
  })
  await refresh.click()
  const pending = await liveRead.promise
  await openZoneActions(page)
  await expect(refresh).toBeDisabled()
  await pending.fulfill({
    json: {
      ...zone,
      dnssec: true,
      dnssec_details: signedDetails,
    },
  })
  await audit
  await expect(refresh).toBeEnabled()
  await expect(
    page.getByRole('button', { name: 'Disable DNSSEC', exact: true }),
  ).toBeVisible()
  expect(directoryPosts).toBe(0)
  expect(reads).toEqual(['true', undefined])
})

test('an empty selected server retains access to zones on other connections', async ({
  page,
}) => {
  const otherServer = {
    ...server,
    id: otherServerId,
    name: 'Other DNS',
  }
  await listServers(page, [server, otherServer])
  const otherPath = `${prefix}/servers/${otherServer.id}/zones`
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(otherServer.id, [zone]) }),
  )
  await page.route(`**${otherPath}/${zoneId}`, (route) =>
    route.fulfill({ json: zone }),
  )
  await page.goto(`${zonesURL}?server=${serverId}`)
  await expect(
    page.getByRole('heading', { name: 'No zones on this server' }),
  ).toBeVisible()
  await page.getByRole('button', { name: /example.test.*Other DNS/ }).click()
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(page).toHaveURL(new RegExp(`server=${otherServer.id}`))
})

test('restores DNS filters and sorting without losing the selected zone', async ({
  page,
}) => {
  const search = page.getByLabel('Search', { exact: true })
  const ttl = page.getByRole('columnheader', { name: /TTL/ })
  await page.goto(`${selectedZoneURL}&q=www&type=A&sort=-ttl,name,type`)
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(search).toHaveValue('www')
  await expect(ttl).toHaveAttribute('aria-sort', 'descending')
  await page.reload()
  await expect(search).toHaveValue('www')
  await expect(ttl).toHaveAttribute('aria-sort', 'descending')
  await search.fill('example')
  await expect(page).toHaveURL(/q=example/)
  expect(new URL(page.url()).searchParams.get('zone')).toBe(zoneId)
})

test('restores the server zone filter and sorting after reload', async ({
  page,
}) => {
  await page.goto(
    `${serversURL}?server=${serverId}&q=example&kind=primary&sort=-serial`,
  )
  const filter = page.locator('#server-zone-search')
  const serial = page.getByRole('columnheader', { name: /SOA serial/i })
  await expect(filter).toHaveValue('example')
  await expect(serial).toHaveAttribute('aria-sort', 'descending')
  await page.reload()
  await expect(filter).toHaveValue('example')
  await expect(serial).toHaveAttribute('aria-sort', 'descending')
})

for (const status of [403, 404]) {
  test(`directory ${status} closes an editor and discards inaccessible pages`, async ({
    page,
  }) => {
    await watchCatalog(page)
    let response = 200
    const remaining = { ...zone, id: 'public', name: 'public.test.' }
    await page.route(`**${inventoryPath}/public`, (route) =>
      route.fulfill({ json: remaining }),
    )
    await page.route(directory, (route) => {
      if (response !== 200)
        return route.fulfill({
          status: response,
          json: { ...unavailable, status: response },
        })
      return route.fulfill({ json: directoryPage(serverId, [zone]) })
    })
    await page.goto(selectedZoneURL)
    const draft = await editAddress(page, '192.0.2.27')
    response = 503
    await page.clock.fastForward(61_000)
    await expect(page.getByText('Zone list refresh failed.')).toBeVisible()
    await expect(draft).toHaveValue('192.0.2.27')
    response = status
    await page.clock.fastForward(61_000)
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(page.getByText('Zone access changed')).toBeVisible()
    response = 503
    const failed = page.waitForResponse(`**${directoryPath}`)
    await page.getByRole('button', { name: 'Try again' }).click()
    await (await failed).finished()
    await page.clock.runFor(250)
    await expect(page.getByText('Zone access changed')).toBeVisible()
    await expect(page.getByText(zoneId, { exact: true })).toHaveCount(0)
    await page.route(directory, (route) =>
      route.fulfill({ json: directoryPage(serverId, [remaining]) }),
    )
    await page.getByRole('button', { name: 'Try again' }).click()
    await expect(
      page.getByRole('button', { name: /public.test/ }),
    ).toBeVisible()
    await expect(page.getByText(zoneId, { exact: true })).toHaveCount(0)
  })
}

test('keeps an edit on its concrete copy through regrouping, count expiry and revocation', async ({
  page,
}) => {
  const { primary, other: receiver } = await watchServerPair(page, 'Receiver')
  const counts = observedCounts(45, 12)
  let grouped = true
  const source = {
    ...directoryCopy(serverId, { ...zone, observed_counts: counts }),
    transfer_role: 'primary',
  }
  const secondary = {
    ...directoryCopy(receiver.id, { ...zone, kind: 'secondary' }),
    transfer_role: 'secondary',
    suppliers: [{ server_id: serverId, zone_id: zoneId }],
  }
  await page.route(
    `**${prefix}/servers/${receiver.id}/zones/${zoneId}`,
    (route) =>
      route.fulfill({
        json: {
          ...zone,
          kind: 'secondary',
          role: 'operator',
          zone_context: 'C'.repeat(43),
          capabilities: zoneCapabilities('secondary'),
        },
      }),
  )
  await page.route(directory, (route) =>
    route.fulfill({
      json: {
        ...directoryPage(serverId, [zone]),
        revision: String(grouped),
        complete: grouped,
        items: grouped
          ? [{ copies: [source, secondary], unresolved: false }]
          : [
              { copies: [source], unresolved: false },
              { copies: [secondary], unresolved: true },
            ],
      },
    }),
  )
  await page.goto(selectedZoneURL)
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  await expect(
    index.getByRole('button', { name: /example.test.*2 copies/ }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Open copy on Receiver' }).click()
  await expect(
    page.getByRole('button', { name: 'Selected copy on Receiver' }),
  ).toBeDisabled()
  await expect(
    page.getByText('Source', { exact: true }).locator('..'),
  ).toContainText(server.name)
  await expect(page.getByText('Your access').locator('..')).toContainText(
    'operator',
  )
  await expect(page.getByRole('button', { name: '+ RRset' })).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Edit', exact: true }),
  ).toHaveCount(0)
  grouped = false
  await page.clock.fastForward(61_000)
  await expect(index.getByText(/1 verified · 1 unresolved/)).toBeVisible()
  await expect(
    index
      .getByRole('region', { name: 'Unresolved copies' })
      .getByRole('button', { name: /Unresolved.*Receiver/, pressed: true }),
  ).toBeVisible()
  grouped = true
  await page.clock.fastForward(61_000)
  await expect(
    page.getByRole('button', { name: 'Selected copy on Receiver' }),
  ).toBeDisabled()
  await page.getByRole('button', { name: 'Open copy on Primary DNS' }).click()
  await expect(page.getByText('Records 45')).toBeVisible()
  const draft = await editAddress(page, '192.0.2.27')
  grouped = false
  await page.clock.fastForward(61_000)
  await expect(page.getByText('Zone copies')).toHaveCount(0)
  await expect(page.getByText(/Unresolved.*Receiver/)).toBeVisible()
  await expect(draft).toHaveValue('192.0.2.27')
  grouped = true
  await page.clock.fastForward(61_000)
  await expect(page.getByText('Records 45')).toBeVisible()
  await page.clock.fastForward(31 * 60_000)
  await expect(page.getByText('Records 45')).toHaveCount(0)
  await expect(page.getByText('Zone copies')).toBeVisible()
  await expect(draft).toHaveValue('192.0.2.27')
  await page.route(`**${zonePath}`, (route) => route.fulfill(accessDenied))
  primary.scope_revision = 'revoked'
  await page.clock.fastForward(61_000)
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('machine actions require an explicit endpoint and keep the logical target', async ({
  page,
}) => {
  const endpoints = [
    { id: '44444444-4444-4444-8444-444444444444', name: 'ns1' },
    { id: '55555555-5555-4555-8555-555555555555', name: 'ns2' },
  ]
  await listServers(page, [{ ...server, endpoints, member_count: 2 }])
  const targets: (string | null)[] = []
  await page.route(`**${zonePath}/actions/notify**`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      zone.zone_context,
    )
    targets.push(new URL(route.request().url()).searchParams.get('endpoint_id'))
    return route.fulfill({ json: { status: 'succeeded' } })
  })
  await page.goto(zonesURL)
  const menu = await openZoneActions(page)
  await menu.getByRole('button', { name: 'Notify servers' }).click()
  const dialog = page.getByRole('dialog')
  const send = dialog.getByRole('button', { name: 'Send NOTIFY' })
  await expect(send).toBeDisabled()
  await dialog.getByRole('radio', { name: 'ns2' }).check()
  await send.click()
  await expect(dialog).toHaveCount(0)
  expect(targets).toEqual([endpoints[1]!.id])
})

test('debounces directory search and reads the matching zone only after selection', async ({
  page,
}) => {
  const queries: string[] = []
  const detailReads: string[] = []
  const match = otherZone
  for (const target of [zone, match])
    await page.route(`**${inventoryPath}/${target.id}`, (route) => {
      detailReads.push(target.id)
      return route.fulfill({ json: target })
    })
  await page.route(directory, (route) => {
    const term = new URL(route.request().url()).searchParams.get('search')
    if (term) queries.push(term)
    return route.fulfill({
      json: term
        ? {
            ...directoryPage(serverId, [match]),
            revision: 'filtered',
          }
        : { ...directoryPage(serverId, [zone]), next_cursor: 'later' },
    })
  })
  await page.goto(zonesURL)
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  const selected = page.getByRole('heading', { name: zoneId, exact: true })
  await expect(selected).toBeVisible()
  await index
    .getByLabel('Zone search')
    .pressSequentially('other', { delay: 60 })
  await expect(page).toHaveURL(/zoneQ=other/)
  const result = index.getByRole('button', { name: match.name })
  await expect(result).toBeVisible()
  await expect(selected).toBeVisible()
  expect(detailReads).toEqual([zoneId])
  await result.click()
  await expect(page).toHaveURL(/zone=other\.test/)
  await expect(
    page.getByRole('heading', { name: match.name, exact: true }),
  ).toBeVisible()
  expect(detailReads).toEqual([zoneId, match.id])
  expect(queries).toEqual(['other'])
})

test('pins the first concrete target on a bare route as the directory regroups', async ({
  page,
}) => {
  const { other: source } = await watchServerPair(page, 'Source DNS')
  let grouped = false
  await page.route(directory, (route) =>
    route.fulfill({
      json: {
        ...directoryPage(serverId, [zone]),
        refresh_pending: !grouped,
        revision: String(grouped),
        items: [
          {
            unresolved: !grouped,
            copies: [
              ...(grouped ? [directoryCopy(source.id, zone)] : []),
              directoryCopy(serverId, zone),
            ],
          },
        ],
      },
    }),
  )
  await page.goto(zonesURL)
  await expect(page.getByRole('cell', { name: '192.0.2.10' })).toBeVisible()
  await expect(page).toHaveURL(
    new RegExp(`server=${serverId}.*zone=example.test`),
  )
  grouped = true
  await page.clock.fastForward(2100)
  await expect(
    page.getByRole('button', { name: 'Selected copy on Primary DNS' }),
  ).toBeDisabled()
  await expect(
    page.getByRole('button', { name: 'Open copy on Source DNS' }),
  ).toBeEnabled()
  await expect(page).toHaveURL(
    new RegExp(`server=${serverId}.*zone=example.test`),
  )
})

test('warns when an empty filtered directory is incomplete', async ({
  page,
}) => {
  await page.route(directory, (route) =>
    route.fulfill({
      json: {
        ...directoryPage(serverId, []),
        complete: false,
      },
    }),
  )
  await page.goto(`${zonesURL}?zoneQ=missing`)
  await expect(
    page.getByRole('heading', {
      name: 'No matching zones loaded',
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByText('The zone list is incomplete.', { exact: false }),
  ).toBeVisible()
})

test('marks a copy count as loaded until its continuation is complete', async ({
  page,
}) => {
  const { primary, items } = await watchCatalog(page)
  for (let i = 1; i <= 2; i++)
    items.push({
      ...primary,
      id: `33333333-3333-4333-8333-${String(i).padStart(12, '0')}`,
      name: `Copy ${i}`,
    })
  await page.route(directory, (route) => {
    const more =
      new URL(route.request().url()).searchParams.get('cursor') === 'copies'
    return route.fulfill({
      json: {
        ...directoryPage(serverId, [zone]),
        items: [
          {
            unresolved: false,
            copies: (more ? items.slice(2) : items.slice(0, 2)).map(({ id }) =>
              directoryCopy(id, zone),
            ),
            more_copies: !more,
          },
        ],
        ...(!more ? { next_cursor: 'copies' } : {}),
      },
    })
  })
  await page.goto(zonesURL)
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  await expect(
    index.getByRole('button', { name: /2 copies loaded/ }),
  ).toBeVisible()
  await index.getByRole('button', { name: 'Load more zones' }).click()
  await expect(
    index.getByRole('button', { name: /3 copies · via/ }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Open copy on Copy 2' }),
  ).toBeVisible()
  await expect(
    index.getByRole('button', { name: 'Load more zones' }),
  ).toHaveCount(0)
})

test('a narrower 200 poll hides detail before the catalog updates and ignores a late operator read', async ({
  page,
}) => {
  await watchCatalog(page)
  const selected = { ...zone, role: 'operator' }
  let narrowed = false
  await page.route(directory, (route) =>
    route.fulfill({
      json: {
        ...directoryPage(
          serverId,
          narrowed ? [blueZone] : [selected, blueZone],
        ),
        revision: String(narrowed),
        refresh_pending: !narrowed,
      },
    }),
  )
  await page.route(`**${inventoryPath}/blue`, (route) =>
    route.fulfill({ json: blueZone }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: selected }),
  )
  await page.goto(selectedZoneURL)
  await expect(
    page.getByRole('button', { name: 'Edit', exact: true }),
  ).toBeVisible()
  const old = await holdNext(page, `**${zonePath}`)
  const draft = await editAddress(page, '192.0.2.27')
  const late = await old.promise
  const check = await holdNext(page, `**${zonePath}`)
  narrowed = true
  await page.clock.fastForward(2100)
  await expect(page.getByText('Checking zone access')).toBeVisible()
  await expect(draft).toHaveCount(0)
  await expect(page.getByText('192.0.2.10')).toHaveCount(0)
  await late.fulfill({ json: selected }).catch(() => undefined)
  await expect(page.getByText('Checking zone access')).toBeVisible()
  await (await check.promise).fulfill(accessDenied)
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await expect(page.getByRole('heading', { name: blueZone.name })).toBeVisible()
  await expect(page.getByText('192.0.2.10')).toHaveCount(0)
})

test('a stale continuation rechecks selected-zone access before the next catalog poll', async ({
  page,
}) => {
  const selected = { ...zone, role: 'operator' }
  const remaining = Array.from({ length: 50 }, (_, index) => ({
    ...zone,
    id: `blue-${index}`,
    name: `blue-${index}.test.`,
    role: 'viewer',
    rrsets: [],
  }))
  let catalogReads = 0
  await page.route(serversRoute, (route) => {
    catalogReads++
    return route.fulfill({
      json: {
        items: [{ ...server, role: undefined, scope_revision: 'original' }],
        total: 1,
      },
    })
  })
  let narrowed = false
  await page.route(directory, (route) => {
    const cursor = new URL(route.request().url()).searchParams.get('cursor')
    if (cursor) {
      expect(cursor).toBe('next')
      narrowed = true
      return route.fulfill({
        status: 409,
        json: { ...unavailable, status: 409, code: 'zone_traversal_changed' },
      })
    }
    return route.fulfill({
      json: narrowed
        ? { ...directoryPage(serverId, remaining), revision: 'narrow' }
        : {
            ...directoryPage(serverId, [selected, ...remaining.slice(0, 49)]),
            next_cursor: 'next',
          },
    })
  })
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: selected }),
  )
  await page.route(`**${inventoryPath}/blue-0`, (route) =>
    route.fulfill({ json: remaining[0] }),
  )
  await page.goto(selectedZoneURL)
  const edit = page.getByRole('button', { name: 'Edit', exact: true })
  await expect(edit).toBeVisible()
  const priorReads = catalogReads
  const check = await holdNext(page, `**${zonePath}`)
  await page.getByRole('button', { name: 'Load more zones' }).click()
  await expect(page.getByRole('button', { name: /blue-49.test/ })).toBeVisible()
  await expect.poll(() => catalogReads).toBeGreaterThan(priorReads)
  await expect(page.getByText('Reading zone details…')).toBeVisible()
  await expect(page.getByText('192.0.2.10')).toHaveCount(0)
  await expect(edit).toHaveCount(0)
  await (await check.promise).fulfill(accessDenied)
  await expect(
    page.getByRole('heading', { name: 'blue-0.test.' }),
  ).toBeVisible()
  await expect(edit).toHaveCount(0)
  await expect(page.getByText('192.0.2.10')).toHaveCount(0)
})

test('a denied first exact read replaces a stale directory and ignores its late response', async ({
  page,
}) => {
  await page.route(directory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [blueZone]) }),
  )
  await page.route(`**${inventoryPath}/blue`, (route) =>
    route.fulfill({ json: blueZone }),
  )
  const stale = await holdNext(page, `**${directoryPath}`)
  const first = await holdNext(page, `**${zonePath}`)
  await page.goto(selectedZoneURL)
  const late = await stale.promise
  await (await first.promise).fulfill(accessDenied)
  await expect(page.getByRole('heading', { name: blueZone.name })).toBeVisible()
  await late
    .fulfill({ json: directoryPage(serverId, [zone]) })
    .catch(() => undefined)
  const index = page.getByRole('navigation', { name: 'DNS zones' })
  await expect(index.getByRole('button', { name: /blue.test/ })).toBeVisible()
  await expect(index.getByRole('button', { name: /example.test/ })).toHaveCount(
    0,
  )
  await expect(page).toHaveURL(/zone=blue/)
})

async function watchSupplier(page: Page, kind: string) {
  const { other: source } = await watchServerPair(page, 'Private DNS')
  const original = {
    ...directoryPage(serverId, [zone]),
    refresh_pending: true,
    items: [
      {
        unresolved: false,
        copies: [
          directoryCopy(source.id, zone),
          {
            ...directoryCopy(serverId, { ...zone, kind }),
            transfer_role: 'secondary',
            suppliers: [{ server_id: source.id, zone_id: zoneId }],
          },
        ],
      },
    ],
  }
  await page.route(directory, (route) => route.fulfill({ json: original }))
  return original
}

for (const change of ['primary', 'secondary', 'viewer'] as const) {
  test(`an exact ${change} read retires stale suppliers without switching zones`, async ({
    page,
  }) => {
    const revoked = change === 'viewer'
    const original = await watchSupplier(
      page,
      revoked ? zone.kind : 'secondary',
    )
    const detail = revoked ? undefined : await holdNext(page, `**${zonePath}`)
    await page.goto(selectedZoneURL)
    const index = page.getByRole('navigation', { name: 'DNS zones' })
    const supplier = page.getByText('Source', { exact: true })
    const copy = page.getByRole('button', { name: 'Open copy on Private DNS' })
    const edit = page.getByRole('button', { name: 'Edit', exact: true })
    await expect(index.getByRole('button', { name: /2 copies/ })).toBeVisible()
    if (revoked) {
      await expect(supplier).toBeVisible()
      await expect(copy).toBeVisible()
    }
    const stale = await holdNext(page, `**${directoryPath}`)
    await page.clock.fastForward(2100)
    const late = await stale.promise
    const fresh = await holdNext(page, `**${directoryPath}`)
    const exact = revoked
      ? { ...zone, role: 'viewer' }
      : { ...zone, kind: change, capabilities: zoneCapabilities(change) }
    await page.route(`**${zonePath}`, (route) => route.fulfill({ json: exact }))
    if (detail) await (await detail.promise).fulfill({ json: exact })
    else await edit.click()
    await expect(page.getByText('Your access').locator('..')).toContainText(
      exact.role,
    )
    await expect(edit).toHaveCount(change === 'primary' ? 1 : 0)
    await expect(supplier).toHaveCount(0)
    await expect(copy).toHaveCount(0)
    await late.fulfill({ json: original }).catch(() => undefined)
    await expect(copy).toHaveCount(0)
    const current = await fresh.promise
    const json = { ...directoryPage(serverId, [exact]), revision: 'narrow' }
    await page.route(directory, (route) => route.fulfill({ json }))
    await current.fulfill({ json })
    await expect(
      index.getByRole('button', { name: /example.test.*via Primary DNS/ }),
    ).toBeVisible()
    await expect(supplier).toHaveCount(0)
    await expect(copy).toHaveCount(0)
    await expect(edit).toHaveCount(change === 'primary' ? 1 : 0)
    await expect(page).toHaveURL(
      new RegExp(`server=${serverId}.*zone=example.test`),
    )
  })
}

test('withdraws old copies while later directory pages are still loading', async ({
  page,
}) => {
  const { other } = await watchServerPair(page, 'Private DNS')
  let changed = false
  let firstReads = 0
  const continuation = directoryPage(serverId, [
    { ...zone, id: 'next', name: 'next.test.' },
  ])
  await page.route(directory, (route) => {
    const cursor = new URL(route.request().url()).searchParams.get('cursor')
    if (cursor) {
      return route.fulfill({
        json: { ...continuation, revision: String(changed) },
      })
    }
    firstReads++
    return route.fulfill({
      json: {
        ...directoryPage(serverId, [zone]),
        revision: String(changed),
        refresh_pending: !changed,
        next_cursor: 'next',
        items: [
          {
            unresolved: false,
            copies: [
              directoryCopy(serverId, zone),
              ...(changed ? [] : [directoryCopy(other.id, zone)]),
            ],
          },
        ],
      },
    })
  })
  await page.goto(zonesURL)
  const old = page.getByRole('button', { name: 'Open copy on Private DNS' })
  await expect(old).toBeVisible()
  const loadMore = page.getByRole('button', { name: 'Load more zones' })
  await loadMore.click()
  const next = page.getByRole('button', { name: /next.test/ })
  await expect(next).toBeVisible()
  const held = await holdNext(page, `**${directoryPath}?*cursor=next*`)
  // Let the new page finish before the catalog recheck can restart the list.
  const catalog = await holdNext(page, serversRoute)
  changed = true
  await page.clock.fastForward(2100)
  const pending = await held.promise
  await expect(old).toHaveCount(0)
  await expect(next).toHaveCount(0)
  await expect(page.getByRole('cell', { name: '192.0.2.10' })).toBeVisible()
  expect(firstReads).toBeLessThanOrEqual(3)
  await pending.fallback()
  await expect(next).toBeVisible()
  await expect(old).toHaveCount(0)
  await (await catalog.promise).fallback()
})
