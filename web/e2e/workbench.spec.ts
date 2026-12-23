import { mockServerProviders } from './helpers/server-providers'
import {
  serverCapabilities,
  zoneCapabilities,
} from './helpers/dns-capabilities'
import { expect, test, type Page, type Route } from '@playwright/test'
import { mockSystemCapabilities } from './helpers/application'
import { readFile } from 'node:fs/promises'

import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import { openZoneActions } from './helpers/zone-actions'

const environmentId = '11111111-1111-4111-8111-111111111111'
const serverId = '22222222-2222-4222-8222-222222222222'
const zoneId = 'example.test.'
const prefix = `/api/v1/environments/${environmentId}`
const zonePath = `${prefix}/servers/${serverId}/zones/${zoneId}`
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
const server = {
  role: 'owner',
  id: serverId,
  environment_id: environmentId,
  name: 'Primary DNS',
  provider: 'fixture-dns',
  provider_name: 'Fixture DNS',
  settings: { base_url: 'https://dns.example.test', server_id: 'localhost' },
  credential_configured: true,
  configured_fields: ['base_url', 'server_id', 'api_key'],
  last_test_status: 'passed',
  last_tested_at: '2026-01-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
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
  rrsets: [
    {
      resource_version: 'B'.repeat(43),
      name: 'www.example.test.',
      type: 'A',
      ttl: 300,
      records: [{ content: '192.0.2.10', disabled: false }],
      comments: [],
    },
  ],
}
const unavailable = {
  type: 'about:blank',
  title: 'Provider unavailable',
  status: 503,
  detail: 'Zone service is temporarily unavailable',
  code: 'zone_service_unavailable',
  request_id: '',
  errors: [],
}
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

async function watchCatalog(page: Page) {
  const primary = {
    ...server,
    scope_revision: 'owner',
    inventory_revision: 'initial',
  }
  const items = [primary]
  await page.clock.install()
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: { items, total: items.length, limit: 100, offset: 0 },
    }),
  )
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

async function holdNext(page: Page, url: string) {
  const pending = Promise.withResolvers<Route>()
  await page.route(url, (route) => pending.resolve(route), { times: 1 })
  return pending
}

test('workbench retains the action error when post-failure readback also fails', async ({
  page,
}) => {
  let readbackFailed = false
  await page.route(`**${zonePath}`, (route) => {
    if (route.request().method() === 'DELETE') {
      readbackFailed = true
      return route.fulfill({ status: 503, json: unavailable })
    }
    return readbackFailed
      ? route.fulfill({ status: 503, json: unavailable })
      : route.fulfill({ json: zone })
  })
  await page.goto(`/environments/${environmentId}/zones`)
  await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Delete zone', exact: true }).click()
  await expect(dialog.getByText(unavailable.detail)).toBeVisible()
  await expect(
    dialog.getByRole('button', { name: 'Delete zone', exact: true }),
  ).toBeDisabled()
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(
    page.getByText('Zone refresh failed — showing last-read records'),
  ).toBeVisible()
  let actions = await openZoneActions(page)
  await expect(
    actions.getByRole('button', { name: 'Export BIND' }),
  ).toBeDisabled()
  readbackFailed = false
  await actions
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  actions = await openZoneActions(page)
  await expect(
    actions.getByRole('button', { name: 'Export BIND' }),
  ).toBeEnabled()
})

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page)
  await mockServerProviders(page)
  await mockEnvironmentCatalog(page, [environment])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        password_policy: { min_length: 12, max_length: 72 },
        csrf_token: 'csrf',
      },
    }),
  )
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [server],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route(`**${prefix}/audit-events?*`, (route) =>
    route.fulfill({ json: { items: [], next_cursor: null } }),
  )
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [{ ...zone, rrsets: [] }] } }),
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
  const inventoryZone = {
    ...zone,
    serial: undefined,
    dnssec: undefined,
    dnssec_details: undefined,
  }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [{ ...inventoryZone, rrsets: [] }] } }),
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
  await page.goto(`/environments/${environmentId}/zones`)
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
  await page.goto(`/environments/${environmentId}/servers`)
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
  const inventoryPath = `${prefix}/servers/${serverId}/zones`
  const cursors: (string | null)[] = []
  await page.route(`**${prefix}/servers/${serverId}/capabilities`, (route) =>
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
  await page.route(
    (url) => url.pathname === inventoryPath,
    (route) => {
      if (route.request().method() !== 'POST') {
        const cursor = new URL(route.request().url()).searchParams.get('cursor')
        cursors.push(cursor)
        return route.fulfill({ json: { items: [zone], next_cursor: 'next' } })
      }
      submitted = route.request().postDataJSON()
      return route.fulfill({ status: 201, json: created })
    },
  )
  await page.route(`**${inventoryPath}/${created.id}`, (route) =>
    route.fulfill({ json: created }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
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

  await page.goto(`/environments/${environmentId}/zones`)
  const configure = page.getByRole('button', { name: 'Configure', exact: true })
  await expect(configure).toBeVisible()
  const headerActions = configure.locator('..').getByRole('button')
  await expect(headerActions.nth(0)).toHaveAccessibleName('More actions')
  await expect(headerActions.nth(1)).toHaveAccessibleName('Configure')
  await expect(headerActions.nth(2)).toHaveAccessibleName('+ RRset')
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

test('record category filters include named records from the complete taxonomy', async ({
  page,
}) => {
  const records = [
    'CNAME',
    'ALIAS',
    'CDS',
    'CDNSKEY',
    'NSEC3PARAM',
    'TXT',
    'LOC',
    'LUA',
    'TYPE65400',
  ]
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...zone,
        dnssec: false,
        rrsets: records.map((type) => ({
          name: `${type.toLowerCase()}.${zoneId}`,
          type,
          ttl: 300,
          records: [{ content: 'presentation value', disabled: false }],
          comments: [],
        })),
      },
    }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
  const table = page.getByRole('table')
  await expect(table.getByText('TYPE65400', { exact: true })).toBeVisible()
  for (const [category, expectedTypes] of [
    ['Alias', ['CNAME', 'ALIAS']],
    ['Security', ['CDS', 'CDNSKEY', 'NSEC3PARAM']],
    ['Metadata', ['TXT']],
    ['Location', ['LOC']],
    ['Dynamic', ['LUA']],
    ['Other', ['TYPE65400']],
  ] as const) {
    await page.getByRole('combobox', { name: 'Category', exact: true }).click()
    await page.getByRole('option', { name: category, exact: true }).click()
    await expect(table.getByRole('row')).toHaveCount(expectedTypes.length + 1)
    for (const type of expectedTypes)
      await expect(table.getByText(type, { exact: true })).toBeVisible()
  }
})

test('selected-zone-only users view scoped overview and audit while hiding environment administration controls', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 900 })
  await mockEnvironmentCatalog(page, [
    { id: environment.id, name: environment.name },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
      },
    }),
  )
  await page.route(`**${prefix}/census`, (route) =>
    route.fulfill({
      json: {
        refresh_pending: false,
        collected_at: '2026-01-01T00:00:00Z',
        servers: [
          {
            id: serverId,
            name: server.name,
            provider: server.provider,
            test_status: 'passed',
            test_code: 'ok',
            zones_read: true,
            incomplete: false,
            zone_count: 1,
            record_count: 1,
            record_model: 'rrsets',
          },
        ],
        zones: {
          complete: true,
          dnssec: { signed: 0, unsigned: 1, unknown: 0 },
          by_provider: [{ key: server.provider, count: 1 }],
          by_kind: [{ key: 'native', count: 1 }],
        },
        records: {
          complete: true,
          models: ['rrsets'],
          by_type: [{ type: 'A', count: 1 }],
        },
        audit_activity: [],
        audit_by_resource: [{ key: 'records', count: 1 }],
      },
    }),
  )
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [{ ...server, role: undefined }],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  const scopedZone = { ...zone, role: 'operator' }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: {
        items: [
          { ...scopedZone, rrsets: [], observed_counts: observedCounts(1, 1) },
        ],
      },
    }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: scopedZone }),
  )

  let auditReads = 0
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
  await page.route(`**${prefix}/audit-events?*`, (route) => {
    auditReads++
    return route.fulfill({
      json: { items: [scopedAuditItem], next_cursor: null },
    })
  })
  await page.route(
    `**${prefix}/servers/${serverId}/audit-events?*`,
    (route) => {
      auditReads++
      return route.fulfill({
        json: { items: [scopedAuditItem], next_cursor: null },
      })
    },
  )

  await page.goto('/')
  await expect(page).toHaveURL('/')
  await expect(
    page.getByRole('heading', { name: environment.name, exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Scoped access', { exact: true })).toBeVisible()
  const navigation = page.getByRole('navigation', {
    name: 'Primary navigation',
  })
  await expect(navigation.getByRole('link')).toHaveText([
    'Overview',
    'Servers',
    'DNS',
    'Audit',
  ])
  await expect(
    navigation.getByRole('link', { name: 'Access', exact: true }),
  ).toHaveCount(0)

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

  await navigation.getByRole('link', { name: 'DNS', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(page.getByText('192.0.2.10', { exact: true })).toBeVisible()
  await expect(
    page.getByRole('button', { name: '+ New zone', exact: true }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: '+ RRset', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Delete zone', exact: true }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('heading', { name: 'Recent activity', exact: true }),
  ).toBeVisible()

  await navigation.getByRole('link', { name: 'Servers', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: server.name, exact: true }),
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
    page.getByRole('heading', { name: 'Recent activity', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('link', { name: 'View audit', exact: true }),
  ).toBeVisible()

  await navigation.getByRole('link', { name: 'Audit', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: 'Audit trail', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('row').filter({ hasText: 'rrset.replace' }),
  ).toBeVisible()
  expect(auditReads).toBeGreaterThan(0)

  await page.setViewportSize({ width: 375, height: 812 })
  await page.getByRole('button', { name: 'Open primary navigation' }).click()
  const sheet = page.getByRole('dialog', { name: 'Navigation' })
  await expect(
    sheet
      .getByRole('navigation', { name: 'Primary navigation' })
      .getByRole('link'),
  ).toHaveText(['Overview', 'Servers', 'DNS', 'Audit'])
  await expect(
    sheet.getByRole('link', { name: 'Access', exact: true }),
  ).toHaveCount(0)
})

test('uses effective zone permissions alongside a weaker environment role', async ({
  page,
}) => {
  await mockEnvironmentCatalog(page, [{ ...environment, role: 'viewer' }])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
      },
    }),
  )
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [{ ...server, role: 'viewer' }],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  const operatorZone = { ...zone, role: 'operator' }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [{ ...operatorZone, rrsets: [] }] } }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: operatorZone }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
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

test('keeps reachable DNS zones visible while warning about a skipped failed connection', async ({
  page,
}) => {
  const failedServerId = '33333333-3333-4333-8333-333333333333'
  let failedZoneReads = 0
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [
          server,
          {
            ...server,
            role: 'owner',
            id: failedServerId,
            name: 'Failed DNS',
            last_test_status: 'failed',
          },
        ],
        total: 2,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route(`**${prefix}/servers/${failedServerId}/zones`, (route) => {
    failedZoneReads++
    return route.abort('blockedbyclient')
  })
  await page.goto(`/environments/${environmentId}/zones`)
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
    rrset_count: rrsets,
  }
}

test('DNS and Servers share projected RRset and record totals including published key values', async ({
  page,
}) => {
  const detail = {
    ...zone,
    dnssec: true,
    rrsets: [
      zone.rrsets[0],
      {
        ...zone.rrsets[0],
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
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            ...detail,
            dnssec: signed,
            rrsets: [],
            observed_counts: signed ? observedCounts(3, 3) : undefined,
          },
          { ...unsigned, rrsets: [], observed_counts: observedCounts(2, 2) },
        ],
      },
    }),
  )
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
  await page.route(
    `**${prefix}/servers/${serverId}/zones/unsigned.test.`,
    (route) => route.fulfill({ json: unsigned }),
  )
  await page.goto(`/environments/${environmentId}/servers`)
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
  await page.route(`**${prefix}/servers/${serverId}/test`, (route) =>
    route.fulfill({ json: { status: 'passed', code: 'ok' } }),
  )
  signed = false
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(signedRow.getByText('Unsigned', { exact: true })).toBeVisible()
  await expect(signedRow.getByRole('cell').nth(4)).toHaveText('—')
  await expect(signedRow.getByRole('cell').nth(5)).toHaveText('—')
  signed = true
  await page.goto(`/environments/${environmentId}/zones`)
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
  await expect(index.getByText('2 / 2 zones')).toBeVisible()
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
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items } }),
  )
  await page.route(`**${prefix}/servers/${serverId}/zones/*`, (route) => {
    detailReads.push(route.request().url())
    return route.fallback()
  })
  await page.goto(`/environments/${environmentId}/servers`)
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

for (const response of [
  'unavailable signing details',
  'missing published data',
] as const) {
  const incompleteInventory = {
    dnssec_details:
      response === 'missing published data' ? { enabled: true } : undefined,
    record_inventory_incomplete: true,
  }
  test(`DNS reports incomplete record inventory with ${response}`, async ({
    page,
  }) => {
    let metadataComplete = false
    await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
      route.fulfill({
        json: { items: [{ ...zone, dnssec: true, rrsets: [] }] },
      }),
    )
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({
        json: {
          ...zone,
          dnssec: true,
          ...(metadataComplete
            ? { dnssec_details: { enabled: true, keys: [] } }
            : incompleteInventory),
        },
      }),
    )
    await page.goto(`/environments/${environmentId}/zones`)
    await expect(
      page.getByText('RRsets', { exact: true }).locator('..'),
    ).toHaveText('RRsets—')
    await expect(page.getByText('Record inventory incomplete')).toBeVisible()
    await expect(
      page.getByRole('cell', { name: '192.0.2.10', exact: true }),
    ).toBeVisible()
    if (response === 'missing published data')
      await expect(
        page.getByText('Signing status unknown', { exact: true }),
      ).toBeVisible()
    metadataComplete = true
    const actions = await openZoneActions(page)
    await actions
      .getByRole('button', { name: 'Refresh zone', exact: true })
      .click()
    await expect(
      page.getByText('RRsets', { exact: true }).locator('..'),
    ).toHaveText('RRsets1')
    await expect(page.getByText('Record inventory incomplete')).toHaveCount(0)
  })
}

test('server editor retains its draft through a failed inventory poll and environment history change', async ({
  page,
}) => {
  const betaId = '66666666-6666-4666-8666-666666666666'
  await page.clock.install()
  await mockEnvironmentCatalog(page, [
    environment,
    { ...environment, id: betaId, name: 'Beta' },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
      },
    }),
  )
  let inventoryFailed = false
  let inventoryReads = 0
  await page.route(`**${prefix}/servers?*`, (route) => {
    inventoryReads += 1
    return inventoryFailed
      ? route.fulfill({ status: 503, json: unavailable })
      : route.fulfill({
          json: { items: [server], total: 1, limit: 100, offset: 0 },
        })
  })
  let releaseInventory: (() => void) | undefined
  const pendingInventory = new Promise<void>((resolve) => {
    releaseInventory = resolve
  })
  await page.route(
    `**/api/v1/environments/${betaId}/servers?*`,
    async (route) => {
      await pendingInventory
      return route.fulfill({
        json: { items: [], total: 0, limit: 100, offset: 0 },
      })
    },
  )
  let saved: { url: string; body: unknown } | undefined
  await page.route(`**${prefix}/servers/${serverId}`, (route) => {
    saved = { url: route.request().url(), body: route.request().postDataJSON() }
    return route.fulfill({ json: { ...server, name: 'Draft connection' } })
  })
  await page.goto(`/environments/${environmentId}/servers`)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Configure connection' })
  const name = dialog.getByRole('textbox', { name: 'Friendly name' })
  await name.fill('Draft connection')
  inventoryFailed = true
  await page.clock.runFor(62_000)
  await expect.poll(() => inventoryReads).toBeGreaterThanOrEqual(3)
  await expect(
    page.getByRole('heading', {
      name: 'Unable to continue',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft connection')
  inventoryFailed = false
  await page.clock.runFor(60_000)
  await expect(
    page.getByRole('heading', {
      name: server.name,
      exact: true,
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft connection')
  await page.evaluate(
    (path) => window.history.pushState({ ...window.history.state }, '', path),
    `/environments/${betaId}/servers`,
  )
  await expect(page).toHaveURL(`/environments/${betaId}/servers`)
  await expect(name).toHaveValue('Draft connection')
  releaseInventory!()
  await expect(
    page.getByRole('heading', {
      name: 'No DNS connections configured',
      includeHidden: true,
    }),
  ).toBeVisible()
  await expect(name).toHaveValue('Draft connection')
  await dialog.getByRole('button', { name: 'Save connection' }).click()
  await expect
    .poll(() => saved)
    .toEqual({
      url: expect.stringContaining(`${prefix}/servers/${serverId}`),
      body: { name: 'Draft connection' },
    })
  await expect(dialog).toHaveCount(0)
})

test('temporary error titles recover on retry and preserve navigation titles', async ({
  page,
}) => {
  const betaId = '66666666-6666-4666-8666-666666666666'
  await mockEnvironmentCatalog(page, [
    environment,
    { ...environment, id: betaId, name: 'Beta' },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'operator@example.test',
        display_name: 'Operator',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
      },
    }),
  )
  let failed = true
  await page.route(`**${prefix}/servers?*`, (route) =>
    failed
      ? route.fulfill({ status: 503, json: unavailable })
      : route.fulfill({
          json: { items: [server], total: 1, limit: 100, offset: 0 },
        }),
  )
  await page.route(`**${prefix}/servers/${serverId}/test`, (route) =>
    route.fulfill({ json: { status: 'passed', code: 'ok' } }),
  )
  await page.route(`**${prefix}/grants`, (route) => route.fulfill({ json: [] }))
  await page.route(`**/api/v1/environments/${betaId}/servers?*`, (route) =>
    route.fulfill({ json: { items: [], total: 0, limit: 100, offset: 0 } }),
  )
  await page.goto(`/environments/${environmentId}/servers`)
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Error – Izena')
  failed = false
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: server.name, exact: true }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Servers – Izena')
  failed = true
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(
    page.getByRole('heading', { name: 'Unable to continue' }),
  ).toBeVisible()
  await expect(page).toHaveTitle('Error – Izena')
  // Same-document navigation to another environment retains the Servers head tag.
  await page.evaluate(
    (path) => window.history.pushState({ ...window.history.state }, '', path),
    `/environments/${betaId}/servers`,
  )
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
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: { items: [{ ...zone, dnssec: false, rrsets: [] }] },
    }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: {
        ...zone,
        dnssec_details: { ...signedDetails, enabled: false },
        published_rrsets: [publishedRRset],
        rrsets: [
          ...zone.rrsets,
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
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(
    page.getByText('Signing still active', { exact: true }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('navigation', { name: 'DNS zones' })
      .getByText('Unsigned', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText(publishedKey)).toBeVisible()
  await expect(
    page.getByText('2 13 2 DELEGATION', { exact: true }),
  ).toBeVisible()
  await expect(page.getByRole('table').getByText('1 13 2 DIGEST')).toHaveCount(
    0,
  )
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets3')
  await expect(page.getByText('Showing 1–3 of 3 entries')).toBeVisible()
  await page.getByRole('button', { name: 'View DNSSEC details' }).click()
  const details = page.getByRole('dialog')
  await expect(details.getByText('Parent delegation')).toBeVisible()
  await expect(details.getByText('DIGEST', { exact: true })).toBeVisible()
})

test('DNS discards cached signing metadata after readback fails and recovers without a reload', async ({
  page,
}) => {
  let metadataUnavailable = false
  // The detail read can become newer than the index's signing flag.
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: { items: [{ ...zone, dnssec: false, rrsets: [] }] },
    }),
  )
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
    expect(route.request().postDataJSON()).toEqual({ enabled: false })
    metadataUnavailable = true
    return route.fulfill({ json: zone.dnssec_details })
  })
  await page.goto(`/environments/${environmentId}/zones`)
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
  await page.route(`**${prefix}/servers/${serverId}/test`, (route) =>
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
  await page.goto(`/environments/${environmentId}/servers`)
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
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(heading).toBeVisible()
  await expect(connection).toHaveText(serverConnection, { useInnerText: true })
})

test('signing out clears connection feedback before its notification expires', async ({
  page,
}) => {
  await page.clock.install()
  await page.route(`**${prefix}/servers/${serverId}/test`, (route) =>
    route.fulfill({ json: { status: 'passed', code: 'ok' } }),
  )
  await page.route('**/auth/logout', (route) => route.fulfill({ status: 204 }))
  await page.goto(`/environments/${environmentId}/servers`)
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
}, testInfo) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [{ ...server, name: 'a'.repeat(200) }],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route(`**${prefix}/servers/${serverId}/test`, (route) =>
    route.fulfill({ json: { status: 'passed', code: 'ok' } }),
  )
  await page.goto(`/environments/${environmentId}/servers`)
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  const toast = page.getByRole('status')
  await expect(toast).toContainText('Connection passed')
  await page.screenshot({
    path: testInfo.outputPath('toast-long-375.png'),
  })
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
}, testInfo) => {
  await page.setViewportSize({ width: 375, height: 812 })
  const longZone = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.`
  const detail = {
    ...zone,
    id: longZone,
    name: longZone,
    rrsets: [{ ...zone.rrsets[0], name: longZone }],
  }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [{ ...detail, rrsets: [] }] } }),
  )
  await page.route(
    `**${prefix}/servers/${serverId}/zones/${longZone}`,
    (route) => route.fulfill({ json: detail }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
  const action = page.getByRole('button', { name: 'Delete zone', exact: true })
  await action.scrollIntoViewIfNeeded()
  const bounds = await action.evaluate((element) => ({
    width: element.clientWidth,
    content: element.scrollWidth,
  }))
  await page.screenshot({
    path: testInfo.outputPath('delete-zone-long-375.png'),
  })
  expect(bounds.content).toBeLessThanOrEqual(bounds.width)
})

test('workbench reads and exports selected-zone details, then refreshes after a mutation', async ({
  page,
}) => {
  let deleted = false
  await page.route(`**${zonePath}`, (route) => {
    return route.fulfill({
      json: { ...zone, rrsets: deleted ? [] : zone.rrsets },
    })
  })
  await page.route(`**${zonePath}/rrsets?*`, (route) => {
    expect(route.request().method()).toBe('DELETE')
    deleted = true
    return route.fulfill({ status: 204 })
  })
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  const downloaded = page.waitForEvent('download')
  const actions = await openZoneActions(page)
  await actions.getByRole('button', { name: 'Export BIND' }).click()
  await page.getByRole('button', { name: 'Download .zone' }).click()
  const path = await (await downloaded).path()
  expect(path).not.toBeNull()
  expect(await readFile(path!, 'utf8')).toContain('IN\tA\t192.0.2.10')
  await page.getByRole('button', { name: 'Del', exact: true }).click()
  await page.getByRole('button', { name: 'Delete RRset', exact: true }).click()
  await expect(
    page.getByText('The provider reports no RRsets in this zone.'),
  ).toBeVisible()
})

test('workbench shows pending detail without claiming the zone is empty', async ({
  page,
}) => {
  let release!: () => void
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  await page.route(`**${zonePath}`, async (route) => {
    await held
    await route.fulfill({ json: zone })
  })
  try {
    await page.goto(`/environments/${environmentId}/zones`)
    await expect(page.getByText('Reading zone details…')).toBeVisible()
    await expect(
      page.getByRole('button', { name: /example.test.*Primary DNS/ }),
    ).toBeVisible()
    await expect(
      page.getByText('The provider reports no RRsets in this zone.'),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'More actions' }),
    ).toHaveCount(0)
    release()
    await expect(
      page.getByRole('cell', { name: '192.0.2.10', exact: true }),
    ).toBeVisible()
  } finally {
    release()
  }
})

test('workbench reads only the selected zone and moves on after deleting it', async ({
  page,
}) => {
  const other = {
    ...zone,
    id: 'other.test.',
    name: 'other.test.',
    rrsets: [
      {
        ...zone.rrsets[0],
        name: 'www.other.test.',
        records: [{ content: '192.0.2.20', disabled: false }],
      },
    ],
  }
  let deleted = false
  let otherReads = 0
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: {
        items: (deleted ? [other] : [zone, other]).map((item) => ({
          ...item,
          rrsets: [],
        })),
      },
    }),
  )
  await page.route(`**${zonePath}`, (route) => {
    if (route.request().method() === 'DELETE') {
      deleted = true
      return route.fulfill({ status: 204 })
    }
    return route.fulfill({ json: zone })
  })
  await page.route(
    `**${prefix}/servers/${serverId}/zones/other.test.`,
    (route) => {
      otherReads++
      return route.fulfill({ json: other })
    },
  )
  await page.goto(`/environments/${environmentId}/zones`)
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

test('workbench keeps its index and offers retry when zone detail fails', async ({
  page,
}) => {
  let fail = true
  await page.route(`**${zonePath}`, (route) =>
    fail
      ? route.fulfill({ status: 503, json: unavailable })
      : route.fulfill({ json: zone }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(page.getByText('Zone details could not be read')).toBeVisible()
  await expect(
    page.getByRole('button', { name: /example.test.*Primary DNS/ }),
  ).toBeVisible()
  await expect(
    page.getByText('The provider reports no RRsets in this zone.'),
  ).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'More actions' })).toHaveCount(
    0,
  )
  fail = false
  await page.getByRole('button', { name: 'Try again' }).click()
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
})

test('a stopped zone deletion keeps the grants warning after access changes', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(`/environments/${environmentId}/zones`)
  const dialog = page.getByRole('dialog')
  await page.getByRole('button', { name: 'Delete zone' }).click()
  const pending = await holdNext(page, `**${zonePath}`)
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
  await page.goto(`/environments/${environmentId}/zones`)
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

for (const action of ['RRset deletion', 'zone deletion', 'NOTIFY'] as const) {
  test(`workbench shows ${action} failures inside the open confirmation`, async ({
    page,
  }) => {
    const problem = action === 'zone deletion' ? notDispatched : unavailable
    await page.route(`**${zonePath}/**`, (route) =>
      route.request().method() === 'GET'
        ? route.fallback()
        : route.fulfill({ status: 503, json: problem }),
    )
    await page.route(`**${zonePath}`, (route) =>
      route.request().method() === 'GET'
        ? route.fallback()
        : route.fulfill({ status: 503, json: problem }),
    )
    await page.goto(`/environments/${environmentId}/zones`)
    await expect(
      page.getByRole('cell', { name: '192.0.2.10', exact: true }),
    ).toBeVisible()
    const labels: readonly [string, string] =
      action === 'RRset deletion'
        ? ['Del', 'Delete RRset']
        : action === 'zone deletion'
          ? ['Delete zone', 'Delete zone']
          : ['Notify servers', 'Send NOTIFY']
    const actions = action === 'NOTIFY' ? await openZoneActions(page) : page
    await actions.getByRole('button', { name: labels[0], exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('button', { name: labels[1], exact: true }).click()
    if (action === 'RRset deletion') {
      await expect(
        dialog.getByRole('heading', { name: 'Delete RRset?' }),
      ).toBeVisible()
      await expect(
        dialog.getByRole('heading', { name: 'Request failed' }),
      ).toBeVisible()
    }
    await expect(dialog.getByText(problem.detail)).toBeVisible()
    if (action === 'zone deletion') {
      await expect(dialog).not.toContainText('may have taken effect')
      await expect(
        dialog.getByRole('button', { name: 'Delete zone' }),
      ).toBeEnabled()
    }
    await expect(
      dialog.getByRole('button', { name: 'Cancel', exact: true }),
    ).toBeEnabled()
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(dialog).toHaveCount(0)
  })
}

test('only the latest inventory read can seed a new RRset editor', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(`/environments/${environmentId}/zones`)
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

for (const control of ['Export BIND', 'View DNSSEC details', 'Del']) {
  test(`an inventory update expires ${control} even if the new read fails`, async ({
    page,
  }) => {
    const { poll } = await watchCatalog(page)
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({
        json: { ...zone, dnssec: true, dnssec_details: signedDetails },
      }),
    )
    await page.goto(`/environments/${environmentId}/zones`)
    const actions =
      control === 'Export BIND' ? await openZoneActions(page) : page
    await actions.getByRole('button', { name: control, exact: true }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toBeVisible()
    let fail = true
    await page.route(`**${zonePath}`, (route) =>
      fail
        ? route.fulfill({ status: 503, json: unavailable })
        : route.fallback(),
    )
    await poll()
    await expect(page.getByText('Zone details could not be read')).toBeVisible()
    await expect(dialog).toHaveCount(0)
    const remove = page.getByRole('button', { name: 'Del', exact: true })
    await expect(remove).toHaveCount(0)
    fail = false
    await page.getByRole('button', { name: 'Try again' }).click()
    await expect(remove).toBeVisible()
    await expect(dialog).toHaveCount(0)
  })
}

for (const change of ['inventory_revision', 'scope_revision'] as const) {
  for (const result of ['success', 'stopped', 'timeout', 'interrupted']) {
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
      await page.goto(`/environments/${environmentId}/zones`)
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
        const problem = result === 'stopped' ? notDispatched : timedOut
        if (result === 'interrupted') await request.abort('failed')
        else await request.fulfill({ status: problem.status, json: problem })
        if (result !== 'interrupted')
          await expect(dialog).toContainText(problem.detail)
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
}

test('Back to Servers retains the outcome of an in-flight RRset deletion', async ({
  page,
}) => {
  const pending = await holdNext(page, `**${zonePath}/rrsets?*`)
  await page.goto(`/environments/${environmentId}/servers`)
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
  const { primary, items } = await watchCatalog(page)
  const other = {
    ...primary,
    id: '33333333-3333-4333-8333-333333333333',
    name: 'Backup DNS',
  }
  items.push(other)
  await page.route(`**${prefix}/servers/${other.id}/zones`, (route) =>
    route.fulfill({ json: { items: [zone] } }),
  )
  await page.route(`**${prefix}/servers/*/capabilities`, (route) =>
    route.fulfill({ json: serverCapabilities }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(page.getByText('2 / 2 zones')).toBeVisible()
  await page.getByRole('button', { name: '+ New zone' }).click()
  const picker = page.getByRole('combobox', { name: 'DNS connection' })
  await picker.click()
  await page.getByRole('option', { name: other.name }).click()
  await page.getByLabel('Zone name').fill('draft.test')
  const reread = page.waitForRequest(`**${prefix}/servers/${serverId}/zones`)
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
    await page.goto(`/environments/${environmentId}/zones`)
    const edit = page.getByRole('button', { name: 'Edit', exact: true })
    const draft = page.getByLabel('IPv4 address', { exact: true })
    await edit.click()
    await draft.fill('192.0.2.27')
    await page.getByRole('button', { name: 'Replace RRset' }).click()
    const request = await write.promise
    await poll('scope_revision')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await edit.click()
    await draft.fill('192.0.2.99')
    if (outcome === 'success') await request.fulfill({ json: zone.rrsets[0] })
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

test('a refresh never attaches a newer version to a pending member edit', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=${zoneId}`,
  )
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const draft = page.getByLabel('IPv4 address', { exact: true })
  await draft.fill('192.0.2.27')
  const latest = {
    ...zone.rrsets[0]!,
    resource_version: 'C'.repeat(43),
    records: [{ content: '192.0.2.88', disabled: false }],
  }
  await page.route(`**${zonePath}`, (r) =>
    r.fulfill({ json: { ...zone, rrsets: [latest] } }),
  )
  await poll()
  await expect(page.getByText('DNS data changed')).toBeVisible()
  await page.route(`**${zonePath}/rrsets`, (route) => {
    expect(route.request().method()).toBe('PATCH')
    expect(route.request().headers()['izena-expected-version']).toBe(
      zone.rrsets[0]!.resource_version,
    )
    expect(route.request().postDataJSON()).toMatchObject({
      base: zone.rrsets[0],
      changes: [
        {
          original: zone.rrsets[0]!.records[0],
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
    await page.goto(`/environments/${environmentId}/zones`)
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
    let reads = 0
    let submissions = 0
    await page.route(`**${prefix}/servers/${serverId}/zones`, (route) => {
      reads++
      return route.fallback()
    })
    await page.route(`**${zonePath}`, (route) => {
      reads++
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
    await expect(page.getByRole('dialog')).toContainText('Provider throttled')
    await page.clock.fastForward(48000)
    await expect(confirm).toBeEnabled()
    expect([reads, submissions]).toEqual([0, 1])
    await confirm.click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    expect(submissions).toBe(2)
  })
}

test('a denied save keeps a readable draft until loss of access is confirmed', async ({
  page,
}) => {
  await watchCatalog(page)
  await page.goto(`/environments/${environmentId}/zones`)
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const dialog = page.getByRole('dialog')
  const draft = dialog.getByLabel('IPv4 address', { exact: true })
  await draft.fill('192.0.2.27')
  const denied = {
    status: 403,
    json: {
      ...unavailable,
      status: 403,
      code: 'forbidden',
      detail: 'Access denied.',
    },
  }
  await page.route(`**${zonePath}/rrsets`, (route) => route.fulfill(denied))
  const save = dialog.getByRole('button', { name: 'Replace RRset' })
  await save.click()
  await expect(dialog).toContainText('Access denied.')
  await expect(draft).toHaveValue('192.0.2.27')
  await page.route(`**${zonePath}`, (route) => route.fulfill(denied))
  await save.click()
  await expect(dialog).toHaveCount(0)
})

test('keeps a DNS draft through timeout and inventory updates until scope changes', async ({
  page,
}) => {
  const { poll } = await watchCatalog(page)
  await page.route(`**${zonePath}/rrsets`, (route) =>
    route.fulfill({ status: 504, json: timedOut }),
  )
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=${zoneId}`,
  )
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const dialog = page.getByRole('dialog')
  const draft = dialog.getByLabel('IPv4 address', { exact: true })
  await draft.fill('192.0.2.27')
  await dialog.getByRole('button', { name: 'Replace RRset' }).click()
  await expect(dialog).toContainText(timedOut.detail)
  await expect(dialog).toContainText('Refresh the zone before trying again.')
  await poll()
  await expect(dialog.getByText('DNS data changed')).toBeVisible()
  await expect(draft).toHaveValue('192.0.2.27')
  await poll('scope_revision')
  await expect(dialog).toHaveCount(0)
  await expect(page).not.toHaveURL(/zone=example/)
})

test('a dirty RRset editor preserves its original zone across browser Back', async ({
  page,
}) => {
  let releaseOriginal!: () => void
  const originalRead = new Promise<void>((resolve) => {
    releaseOriginal = resolve
  })
  await page.route(`**${zonePath}`, async (route) => {
    await originalRead
    await route.fulfill({ json: zone }).catch(() => undefined)
  })
  const other = {
    ...zone,
    id: 'other.test.',
    name: 'other.test.',
    rrsets: [
      {
        resource_version: 'C'.repeat(43),
        name: 'other.test.',
        type: 'NS',
        ttl: 300,
        records: [{ content: 'ns.original.test.', disabled: false }],
        comments: [],
      },
    ],
  }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [zone, other] } }),
  )
  const otherPath = `${prefix}/servers/${serverId}/zones/other.test.`
  await page.route(`**${otherPath}`, (route) => route.fulfill({ json: other }))
  let savedPath: string | undefined
  let savedBody: { name: string; records: { content: string }[] } | undefined
  await page.route('**/rrsets', (route) => {
    savedPath = new URL(route.request().url()).pathname
    savedBody = route.request().postDataJSON()
    return route.fulfill({ json: other.rrsets[0] })
  })
  try {
    await page.goto(
      `/environments/${environmentId}/zones?server=${serverId}&zone=${zoneId}`,
    )
    await page.getByRole('button', { name: /other.test.*Primary DNS/ }).click()
    await expect(
      page.getByRole('heading', { name: 'other.test.', exact: true }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Edit', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog
      .getByRole('textbox', { name: 'Nameserver', exact: true })
      .fill('ns.changed.test.')
    await page.goBack()
    await expect(page).toHaveURL(new RegExp(`zone=${zoneId}`))
    await expect(
      dialog.getByRole('textbox', { name: 'Nameserver', exact: true }),
    ).toHaveValue('ns.changed.test.')
    await expect(dialog.getByRole('heading')).toContainText('other.test.')
    await expect(page.getByText('Reading zone details…')).toBeAttached()
    await dialog
      .getByRole('button', { name: 'Replace RRset', exact: true })
      .click()
    await expect(dialog).toHaveCount(0)
    expect(savedPath).toBe(`${otherPath}/rrsets`)
    expect(savedBody?.name).toBe('other.test.')
    expect(savedBody?.records[0]?.content).toBe('ns.changed.test.')
  } finally {
    releaseOriginal()
  }
})

test('zone confirmation stays bound while history changes and a delete is pending', async ({
  page,
}) => {
  const other = { ...zone, id: 'other.test.', name: 'other.test.', rrsets: [] }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [zone, other] } }),
  )
  const otherPath = `${prefix}/servers/${serverId}/zones/other.test.`
  let release!: () => void
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  let deletes = 0
  await page.route(`**${otherPath}`, async (route) => {
    if (route.request().method() !== 'DELETE')
      return route.fulfill({ json: other })
    deletes++
    await held
    return route.fulfill({ status: 204 })
  })
  try {
    await page.goto(
      `/environments/${environmentId}/zones?server=${serverId}&zone=${zoneId}`,
    )
    await page.getByRole('button', { name: /other.test.*Primary DNS/ }).click()
    await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByRole('heading')).toHaveText('Delete other.test.?')
    await dialog
      .getByRole('button', { name: 'Delete zone', exact: true })
      .click()
    await expect.poll(() => deletes).toBe(1)
    await page.goBack()
    await expect(
      dialog.getByRole('button', { name: 'Deleting…' }),
    ).toBeDisabled()
    release()
    await expect(dialog).toHaveCount(0)
    await expect(page).toHaveURL(new RegExp(`zone=${zoneId}`))
    expect(deletes).toBe(1)
  } finally {
    release?.()
  }
})

test('explicit unavailable zone never falls back to another zone', async ({
  page,
}) => {
  await page.route(
    `**${prefix}/servers/${serverId}/zones/missing.test.`,
    (route) =>
      route.fulfill({ status: 404, json: { ...unavailable, status: 404 } }),
  )
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=missing.test.`,
  )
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
  const inventoryPath = `${prefix}/servers/${serverId}/zones`
  const cursor = 'next/+?='
  const nextZone = {
    ...zone,
    id: 'outside/zone?1',
    name: 'outside.test.',
    rrsets: [],
    capabilities: { ...zone.capabilities, delete_zone: false },
  }
  const cursors: (string | null)[] = []
  await page.route(
    (url) => url.pathname === inventoryPath,
    (route) => {
      const received = new URL(route.request().url()).searchParams.get('cursor')
      cursors.push(received)
      if (received === null)
        return route.fulfill({ json: { items: [zone], next_cursor: cursor } })
      expect(received).toBe(cursor)
      return cursors.length === 2
        ? route.fulfill({ json: unavailable, status: 503 })
        : route.fulfill({ json: { items: [nextZone] } })
    },
  )
  await page.route(
    `**${inventoryPath}/${encodeURIComponent(nextZone.id)}`,
    (route) => route.fulfill({ json: nextZone }),
  )
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=${encodeURIComponent(nextZone.id)}`,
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
  const inventoryPath = `${prefix}/servers/${serverId}/zones`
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
  await page.route(`**${inventoryPath}/${nextZone.id}`, (route) =>
    route.fulfill({ json: nextZone }),
  )
  await page.goto(`/environments/${environmentId}/servers?server=${serverId}`)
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

test('refresh reads zone details and audit with the complete server and zone identity', async ({
  page,
}) => {
  let signed = false
  const detailReads: (string | undefined)[] = []
  const auditIdentities: { server: string | null; zone: string | null }[] = []
  await page.route(`**${zonePath}`, (route) => {
    detailReads.push(route.request().headers()['izena-allow-cached'])
    return route.fulfill({
      json: {
        ...zone,
        cache_ttl_ms: 10_000,
        dnssec: signed,
        dnssec_details: signed ? signedDetails : zone.dnssec_details,
      },
    })
  })
  await page.route(`**${prefix}/audit-events?*`, (route) => {
    const url = new URL(route.request().url())
    auditIdentities.push({
      server: url.searchParams.get('server_id'),
      zone: url.searchParams.get('zone_id'),
    })
    return route.fulfill({ json: { items: [], next_cursor: null } })
  })
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(
    page.getByRole('button', { name: 'Secure zone', exact: true }),
  ).toBeVisible()
  const actions = await openZoneActions(page)
  const refresh = actions.getByRole('button', {
    name: 'Refresh zone',
    exact: true,
  })
  await expect(refresh).toBeEnabled()
  expect(detailReads).toEqual(['true'])
  const matchingAudits = () =>
    auditIdentities.filter(
      (identity) => identity.server === serverId && identity.zone === zoneId,
    ).length
  const auditsBeforeRefresh = matchingAudits()
  signed = true
  await refresh.click()
  await expect(
    page.getByRole('button', { name: 'Disable DNSSEC', exact: true }),
  ).toBeVisible()
  expect(detailReads).toEqual(['true', undefined])
  await expect.poll(matchingAudits).toBeGreaterThan(auditsBeforeRefresh)
})

test('an empty selected server retains access to zones on other connections', async ({
  page,
}) => {
  const otherServer = {
    ...server,
    id: '33333333-3333-4333-8333-333333333333',
    name: 'Other DNS',
  }
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: { items: [server, otherServer], total: 2, limit: 100, offset: 0 },
    }),
  )
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: { items: [] } }),
  )
  const otherPath = `${prefix}/servers/${otherServer.id}/zones`
  await page.route(`**${otherPath}`, (route) =>
    route.fulfill({ json: { items: [{ ...zone, rrsets: [] }] } }),
  )
  await page.route(`**${otherPath}/${zoneId}`, (route) =>
    route.fulfill({ json: zone }),
  )
  await page.goto(`/environments/${environmentId}/zones?server=${serverId}`)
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
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=${zoneId}&q=www&type=A&sort=-ttl,name,type`,
  )
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  await expect(page.getByLabel('Search', { exact: true })).toHaveValue('www')
  await expect(page.getByRole('columnheader', { name: /TTL/ })).toHaveAttribute(
    'aria-sort',
    'descending',
  )
  await page.reload()
  await expect(page.getByLabel('Search', { exact: true })).toHaveValue('www')
  await expect(page.getByRole('columnheader', { name: /TTL/ })).toHaveAttribute(
    'aria-sort',
    'descending',
  )
  await page.getByLabel('Search', { exact: true }).fill('example')
  await expect(page).toHaveURL(/q=example/)
  expect(new URL(page.url()).searchParams.get('zone')).toBe(zoneId)
})

test('restores the server zone filter and sorting after reload', async ({
  page,
}) => {
  await page.goto(
    `/environments/${environmentId}/servers?server=${serverId}&q=example&kind=primary&sort=-serial`,
  )
  await expect(page.locator('#server-zone-search')).toHaveValue('example')
  await expect(
    page.getByRole('columnheader', { name: /SOA serial/i }),
  ).toHaveAttribute('aria-sort', 'descending')
  await page.reload()
  await expect(page.locator('#server-zone-search')).toHaveValue('example')
  await expect(
    page.getByRole('columnheader', { name: /SOA serial/i }),
  ).toHaveAttribute('aria-sort', 'descending')
})
