import { openZoneActions } from './helpers/zone-actions'
import { expect, test } from '@playwright/test'
import { mockSystemCapabilities } from './helpers/application'
import { readFile } from 'node:fs/promises'

import { mockEnvironmentCatalog } from './helpers/environment-catalog'

const environmentId = '11111111-1111-4111-8111-111111111111'
const serverId = '22222222-2222-4222-8222-222222222222'
const zoneId = 'example.test.'
const prefix = `/api/v1/environments/${environmentId}`
const zonePath = `${prefix}/servers/${serverId}/zones/${zoneId}`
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
  base_url: 'https://dns.example.test',
  server_id: 'localhost',
  api_key_configured: true,
  ca_bundle_configured: false,
  last_test_status: 'passed',
  last_tested_at: '2026-01-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}
const zone = {
  role: 'owner',
  id: zoneId,
  name: zoneId,
  kind: 'primary',
  serial: 12,
  rrsets: [
    {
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
  title: 'PowerDNS unavailable',
  status: 503,
  detail: 'Outcome unknown. Read the current zone before retrying.',
  code: 'dependency_unavailable',
  request_id: '',
  errors: [],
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
    route.fulfill({ json: [{ ...zone, rrsets: [] }] }),
  )
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: zone }))
  await page.route(`**${zonePath}/dnssec`, (route) =>
    route.fulfill({ json: { enabled: false, keys: [] } }),
  )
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

test('selected-zone-only users enter DNS without environment administration links', async ({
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
    route.fulfill({ json: [{ ...scopedZone, rrsets: [] }] }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: scopedZone }),
  )

  let auditReads = 0
  await page.route(`**${prefix}/audit-events?*`, (route) => {
    auditReads++
    return route.abort('blockedbyclient')
  })
  await page.route(
    `**${prefix}/servers/${serverId}/audit-events?*`,
    (route) => {
      auditReads++
      return route.abort('blockedbyclient')
    },
  )
  await page.goto('/')
  await expect(page).toHaveURL(`/environments/${environmentId}/zones`)
  await expect(
    page.getByRole('heading', { name: zoneId, exact: true }),
  ).toBeVisible()
  const navigation = page.getByRole('navigation', {
    name: 'Primary navigation',
  })
  await expect(
    navigation.getByRole('link', { name: 'DNS', exact: true }),
  ).toBeVisible()
  for (const name of ['Overview', 'Access', 'Audit'])
    await expect(
      navigation.getByRole('link', { name, exact: true }),
    ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: '+ New zone', exact: true }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: '+ RRset', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Delete zone', exact: true }),
  ).toHaveCount(0)
  await navigation.getByRole('link', { name: 'Servers', exact: true }).click()
  await expect(
    page.getByRole('heading', { name: server.name, exact: true }),
  ).toBeVisible()
  for (const name of [
    'Test connection',
    'Edit',
    'Replace credential',
    'Remove server',
    '+ Add server',
    'Check all',
  ])
    await expect(page.getByRole('button', { name, exact: true })).toHaveCount(0)

  await expect(page.getByText('Recent activity', { exact: true })).toHaveCount(
    0,
  )
  await expect(
    page.getByRole('link', { name: 'View audit', exact: true }),
  ).toHaveCount(0)
  expect(auditReads).toBe(0)

  await page.goto(`/environments/${environmentId}`)
  await expect(page).toHaveURL(`/environments/${environmentId}/zones`)
  await expect(page.getByText('192.0.2.10', { exact: true })).toBeVisible()
  await page.setViewportSize({ width: 375, height: 812 })
  await page.getByRole('button', { name: 'Open primary navigation' }).click()
  const sheet = page.getByRole('dialog', { name: 'Navigation' })
  await expect(
    sheet.getByRole('link', { name: 'DNS', exact: true }),
  ).toBeVisible()
  for (const name of ['Overview', 'Access', 'Audit'])
    await expect(sheet.getByRole('link', { name, exact: true })).toHaveCount(0)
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
    route.fulfill({ json: [{ ...operatorZone, rrsets: [] }] }),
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
  const unsigned = {
    ...detail,
    id: 'unsigned.test.',
    name: 'unsigned.test.',
    kind: 'secondary',
    serial: 2,
    dnssec: false,
  }
  const metadata = {
    enabled: true,
    keys: [
      {
        id: 1,
        key_type: 'csk',
        active: true,
        published: true,
        key_tag: 1,
        dnskey: '257 3 13 published-key',
        ds: ['1 13 2 DIGEST', '1 13 4 DIGEST'],
      },
    ],
  }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({
      json: [detail, unsigned].map((item) => ({ ...item, rrsets: [] })),
    }),
  )
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: detail }))
  await page.route(
    `**${prefix}/servers/${serverId}/zones/unsigned.test.`,
    (route) => route.fulfill({ json: unsigned }),
  )
  await page.route(
    `**${prefix}/servers/${serverId}/zones/*/dnssec`,
    (route) => {
      expect(route.request().url()).toContain(`${zoneId}/dnssec`)
      return route.fulfill({ json: metadata })
    },
  )
  await page.goto(`/environments/${environmentId}/servers`)
  const signedRow = page.getByRole('row').filter({ hasText: zoneId })
  const unsignedRow = page
    .getByRole('row')
    .filter({ hasText: 'unsigned.test.' })
  await expect(signedRow.getByText('Signed', { exact: true })).toBeVisible()
  await expect(unsignedRow.getByText('Unsigned', { exact: true })).toBeVisible()
  await expect(signedRow.getByRole('cell').nth(4)).toHaveText('4')
  await expect(signedRow.getByRole('cell').nth(5)).toHaveText('5')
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
  detail.dnssec = false
  await page
    .getByRole('button', { name: 'Test connection', exact: true })
    .click()
  await expect(signedRow.getByRole('cell').nth(4)).toHaveText('2')
  await expect(signedRow.getByRole('cell').nth(5)).toHaveText('2')
  detail.dnssec = true
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets4')
  await expect(page.getByText('Showing 1–4 of 4 entries')).toBeVisible()
  await expect(page.getByText('257 3 13 published-key')).toBeVisible()
  await expect(page.getByText('1 13 2 DIGEST')).toBeVisible()
  await expect(page.getByText('1 13 4 DIGEST')).toBeVisible()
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

test('Servers only reads signed visible-page keys and does not present partial counts after metadata failure', async ({
  page,
}) => {
  const items = Array.from({ length: 22 }, (_, index) => ({
    ...zone,
    id: `zone-${String(index).padStart(2, '0')}.test.`,
    name: `zone-${String(index).padStart(2, '0')}.test.`,
    dnssec: index !== 1,
    rrsets: [],
  }))
  const keyReads = new Set<string>()
  let releaseMetadata!: () => void
  const metadataPending = new Promise<void>((resolve) => {
    releaseMetadata = resolve
  })
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: items }),
  )
  await page.route(`**${prefix}/servers/${serverId}/zones/*`, (route) => {
    const item = items.find((entry) => route.request().url().endsWith(entry.id))
    return item
      ? route.fulfill({ json: { ...item, rrsets: zone.rrsets } })
      : route.fallback()
  })
  await page.route(
    `**${prefix}/servers/${serverId}/zones/*/dnssec`,
    async (route) => {
      const id = new URL(route.request().url()).pathname.split('/').at(-2)!
      keyReads.add(id)
      if (id === 'zone-00.test.') await metadataPending
      return route.fulfill({ status: 503, json: unavailable })
    },
  )
  await page.goto(`/environments/${environmentId}/servers`)
  const first = page.getByRole('row').filter({ hasText: 'zone-00.test.' })
  try {
    await expect(first.getByRole('cell').nth(4)).toHaveText('…')
    await expect(first.getByRole('cell').nth(5)).toHaveText('…')
    await expect.poll(() => keyReads.size).toBe(19)
    await expect(page.getByRole('row')).toHaveCount(21)
  } finally {
    releaseMetadata()
  }
  await expect(first.getByRole('cell').nth(4)).toHaveText('—')
  await expect(first.getByRole('cell').nth(5)).toHaveText('—')
  await expect.poll(() => keyReads.size).toBe(19)
  expect(keyReads.has('zone-01.test.')).toBe(false)
  expect(keyReads.has('zone-20.test.')).toBe(false)
  expect(keyReads.has('zone-21.test.')).toBe(false)
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('cell', { name: 'zone-20.test.', exact: true }),
  ).toBeVisible()
  await expect.poll(() => keyReads.size).toBe(21)
  await expect(page.getByRole('row')).toHaveCount(3)
  await page.locator('#server-zone-search').fill('zone-01')
  const unsigned = page.getByRole('row').filter({ hasText: 'zone-01.test.' })
  await expect(unsigned.getByRole('cell').nth(4)).toHaveText('1')
  await expect(unsigned.getByRole('cell').nth(5)).toHaveText('1')
  await expect(page.getByRole('row')).toHaveCount(2)
  expect(keyReads.has('zone-01.test.')).toBe(false)
})

for (const response of ['error', 'missing keys'] as const) {
  test(`Servers clears cached projected counts when signed metadata returns ${response}`, async ({
    page,
  }) => {
    let metadataUnavailable = false
    const signedZone = { ...zone, dnssec: true }
    await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
      route.fulfill({ json: [{ ...signedZone, rrsets: [] }] }),
    )
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({ json: signedZone }),
    )
    await page.route(`**${zonePath}/dnssec`, (route) =>
      metadataUnavailable
        ? response === 'error'
          ? route.fulfill({ status: 503, json: unavailable })
          : route.fulfill({ json: { enabled: true } })
        : route.fulfill({
            json: {
              enabled: true,
              keys: [
                {
                  id: 1,
                  key_type: 'csk',
                  active: true,
                  published: true,
                  key_tag: 1,
                  dnskey: '257 3 13 published-key',
                },
              ],
            },
          }),
    )
    await page.route(`**${prefix}/servers/${serverId}/test`, (route) =>
      route.fulfill({ json: { status: 'passed', code: 'ok' } }),
    )
    await page.goto(`/environments/${environmentId}/servers`)
    const row = page.getByRole('row').filter({ hasText: zoneId })
    await expect(row.getByRole('cell').nth(4)).toHaveText('2')
    await expect(row.getByRole('cell').nth(5)).toHaveText('2')
    metadataUnavailable = true
    await page
      .getByRole('button', { name: 'Test connection', exact: true })
      .click()
    await expect(row.getByRole('cell').nth(4)).toHaveText('—')
    await expect(row.getByRole('cell').nth(5)).toHaveText('—')
  })

  test(`DNS keeps signed counts unknown when metadata returns ${response}`, async ({
    page,
  }) => {
    let metadataComplete = false
    await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
      route.fulfill({ json: [{ ...zone, dnssec: true, rrsets: [] }] }),
    )
    await page.route(`**${zonePath}`, (route) =>
      route.fulfill({ json: { ...zone, dnssec: true } }),
    )
    await page.route(`**${zonePath}/dnssec`, (route) =>
      metadataComplete
        ? route.fulfill({ json: { enabled: true, keys: [] } })
        : response === 'error'
          ? route.fulfill({ status: 503, json: unavailable })
          : route.fulfill({ json: { enabled: true } }),
    )
    await page.goto(`/environments/${environmentId}/zones`)
    await expect(
      page.getByText('RRsets', { exact: true }).locator('..'),
    ).toHaveText('RRsets—')
    await expect(page.getByText('DNSSEC entries unavailable')).toBeVisible()
    await expect(
      page.getByRole('cell', { name: '192.0.2.10', exact: true }),
    ).toBeVisible()
    if (response === 'missing keys')
      await expect(page.getByText('Signed', { exact: true })).toBeVisible()
    metadataComplete = true
    const actions = await openZoneActions(page)
    await actions
      .getByRole('button', { name: 'Refresh zone', exact: true })
      .click()
    await expect(
      page.getByText('RRsets', { exact: true }).locator('..'),
    ).toHaveText('RRsets1')
    await expect(page.getByText('DNSSEC entries unavailable')).toHaveCount(0)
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
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Edit connection' })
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
      name: 'No PowerDNS Authoritative connection configured',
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
      name: 'No PowerDNS Authoritative connection configured',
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

test('DNS uses requested signing metadata when the zone reports unsigned', async ({
  page,
}) => {
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: { ...zone, dnssec: false } }),
  )
  await page.route(`**${zonePath}/dnssec`, (route) =>
    route.fulfill({
      json: {
        enabled: true,
        keys: [
          {
            id: 1,
            key_type: 'csk',
            active: true,
            published: true,
            key_tag: 1,
            dnskey: '257 3 13 published-key',
            ds: ['1 13 2 DIGEST'],
          },
        ],
      },
    }),
  )
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(page.getByText('Signed', { exact: true })).toBeVisible()
  await expect(page.getByText('257 3 13 published-key')).toBeVisible()
  await expect(page.getByText('1 13 2 DIGEST')).toBeVisible()
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets3')
  await expect(page.getByText('Showing 1–3 of 3 entries')).toBeVisible()
})

test('DNS discards cached signing metadata after readback fails and recovers without a reload', async ({
  page,
}) => {
  let signed = true
  let detailReportsSigning = true
  let metadataUnavailable = false
  const keys = [
    {
      id: 1,
      key_type: 'csk',
      active: true,
      published: true,
      key_tag: 1,
      dnskey: '257 3 13 published-key',
      ds: ['1 13 2 DIGEST'],
    },
  ]
  // The detail read can become newer than the index's signing flag.
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: [{ ...zone, dnssec: false, rrsets: [] }] }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({
      json: { ...zone, ...(detailReportsSigning ? { dnssec: signed } : {}) },
    }),
  )
  await page.route(`**${zonePath}/dnssec`, (route) => {
    if (route.request().method() === 'PUT') {
      signed = false
      metadataUnavailable = true
      return route.fulfill({ json: { enabled: false, keys: [] } })
    }
    return metadataUnavailable
      ? route.fulfill({ status: 503, json: unavailable })
      : route.fulfill({ json: { enabled: signed, keys: signed ? keys : [] } })
  })
  await page.goto(`/environments/${environmentId}/zones`)
  await expect(page.getByText('257 3 13 published-key')).toBeVisible()
  await page.getByRole('button', { name: 'Unsign zone', exact: true }).click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Unsign zone', exact: true })
    .click()
  await expect(page.getByText('DNSSEC state unavailable.')).toBeVisible()
  await expect(page.getByText('257 3 13 published-key')).toHaveCount(0)
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets—')
  await expect(page.getByRole('button', { name: 'Unsign zone' })).toHaveCount(0)

  signed = true
  await (
    await openZoneActions(page)
  )
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  await expect(page.getByText('DNSSEC entries unavailable')).toBeVisible()
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets—')
  // A successful dedicated read outranks the old unsigned index when the
  // current zone detail no longer reports its signing flag.
  detailReportsSigning = false
  await (
    await openZoneActions(page)
  )
    .getByRole('button', { name: 'Refresh zone', exact: true })
    .click()
  const actions = await openZoneActions(page)
  await expect(
    actions.getByRole('button', { name: 'Refresh zone', exact: true }),
  ).toBeEnabled()
  await page.keyboard.press('Escape')
  metadataUnavailable = false
  await page.getByRole('button', { name: 'Try again', exact: true }).click()
  await expect(page.getByText('257 3 13 published-key')).toBeVisible()
  await expect(
    page.getByText('RRsets', { exact: true }).locator('..'),
  ).toHaveText('RRsets3')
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
    route.fulfill({ json: [{ ...detail, rrsets: [] }] }),
  )
  await page.route(
    `**${prefix}/servers/${serverId}/zones/${longZone}`,
    (route) => route.fulfill({ json: detail }),
  )
  await page.route(
    `**${prefix}/servers/${serverId}/zones/${longZone}/dnssec`,
    (route) => route.fulfill({ json: { enabled: false, keys: [] } }),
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
    page.getByText('PowerDNS reports no RRsets in this zone.'),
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
      page.getByText('PowerDNS reports no RRsets in this zone.'),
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
      json: (deleted ? [other] : [zone, other]).map((item) => ({
        ...item,
        rrsets: [],
      })),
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
  await page.route(
    `**${prefix}/servers/${serverId}/zones/other.test./dnssec`,
    (route) => route.fulfill({ json: { enabled: false, keys: [] } }),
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
    page.getByText('PowerDNS reports no RRsets in this zone.'),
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

test('workbench surfaces administrator recovery instructions without retrying deletion', async ({
  page,
}) => {
  const detail =
    'Deletion or access recovery is incomplete. An administrator must verify the zone in PowerDNS and review its access grants before retrying.'
  let deletes = 0
  await page.route(`**${zonePath}`, (route) => {
    if (route.request().method() !== 'DELETE') return route.fallback()
    deletes += 1
    return route.fulfill({
      status: 503,
      json: {
        ...unavailable,
        code: 'zone_authorization_recovery_required',
        detail,
      },
    })
  })
  await page.goto(`/environments/${environmentId}/zones`)
  await page.getByRole('button', { name: 'Delete zone', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Delete zone', exact: true }).click()
  await expect(dialog.getByText(detail)).toBeVisible()
  await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
  await expect(
    page.getByRole('cell', { name: '192.0.2.10', exact: true }),
  ).toBeVisible()
  expect(deletes).toBe(1)
})

for (const action of ['RRset deletion', 'zone deletion', 'NOTIFY'] as const) {
  test(`workbench shows ${action} failures inside the open confirmation`, async ({
    page,
  }) => {
    await page.route(`**${zonePath}/**`, (route) =>
      route.request().method() === 'GET'
        ? route.fallback()
        : route.fulfill({ status: 503, json: unavailable }),
    )
    await page.route(`**${zonePath}`, (route) =>
      route.request().method() === 'GET'
        ? route.fallback()
        : route.fulfill({ status: 503, json: unavailable }),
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
    await expect(dialog.getByText(unavailable.detail)).toBeVisible()
    await expect(
      dialog.getByRole('button', { name: 'Cancel', exact: true }),
    ).toBeEnabled()
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()
    await expect(dialog).toHaveCount(0)
  })
}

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
        name: 'other.test.',
        type: 'NS',
        ttl: 300,
        records: [{ content: 'ns.original.test.', disabled: false }],
        comments: [],
      },
    ],
  }
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: [zone, other] }),
  )
  const otherPath = `${prefix}/servers/${serverId}/zones/other.test.`
  await page.route(`**${otherPath}`, (route) => route.fulfill({ json: other }))
  await page.route(`**${otherPath}/dnssec`, (route) =>
    route.fulfill({ json: { enabled: false, keys: [] } }),
  )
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
    route.fulfill({ json: [zone, other] }),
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
  await page.route(`**${otherPath}/dnssec`, (route) =>
    route.fulfill({ json: { enabled: false, keys: [] } }),
  )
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

test('refresh reads DNSSEC and audit with the complete server and zone identity', async ({
  page,
}) => {
  let signed = false
  let dnssecReads = 0
  const auditIdentities: { server: string | null; zone: string | null }[] = []
  await page.route(`**${zonePath}/dnssec`, (route) => {
    dnssecReads++
    return route.fulfill({ json: { enabled: signed, keys: [] } })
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
  const readsBeforeRefresh = dnssecReads
  const matchingAudits = () =>
    auditIdentities.filter(
      (identity) => identity.server === serverId && identity.zone === zoneId,
    ).length
  const auditsBeforeRefresh = matchingAudits()
  signed = true
  await refresh.click()
  await expect(
    page.getByRole('button', { name: 'Unsign zone', exact: true }),
  ).toBeVisible()
  await expect.poll(() => dnssecReads).toBeGreaterThan(readsBeforeRefresh)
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
    route.fulfill({ json: [] }),
  )
  const otherPath = `${prefix}/servers/${otherServer.id}/zones`
  await page.route(`**${otherPath}`, (route) =>
    route.fulfill({ json: [{ ...zone, rrsets: [] }] }),
  )
  await page.route(`**${otherPath}/${zoneId}`, (route) =>
    route.fulfill({ json: zone }),
  )
  await page.route(`**${otherPath}/${zoneId}/dnssec`, (route) =>
    route.fulfill({ json: { enabled: false, keys: [] } }),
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
