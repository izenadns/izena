import { expect, test } from '@playwright/test'
import { environmentId, mockApplicationReads } from './helpers/application'
import { zoneCapabilities } from './helpers/dns-capabilities'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'
import {
  mockDNSReads,
  primaryServer,
  directoryPage,
  zoneDirectory,
} from './helpers/dns'
import { expectDraftRecovery, uncertainWrite } from './helpers/editor-recovery'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test('a failed session check on poll pauses the server connection draft', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page, true)
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  const list = `/environments/${environmentId}/servers`
  const mutations: string[] = []
  await page.route(`**/api/v1${list}/${primaryServer.id}`, (route) => {
    const request = route.request()
    expect(request.method()).toBe('PATCH')
    mutations.push(request.url())
    return route.fulfill({
      json: { ...primaryServer, ...request.postDataJSON() },
    })
  })
  await page.goto(list)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  await expectDraftRecovery(page, 'poll', {
    dialog: 'Configure connection',
    field: 'Friendly name',
    save: 'Save connection',
    url: list,
    mutations,
  })
})

test('browser Back pauses an RRset draft when session revalidation fails and preserves it through recovery', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page)
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  const serverId = '77777777-7777-4777-8777-777777777777'
  const zonePath = `/api/v1/environments/${environmentId}/servers/${serverId}/zones`
  const zones = ['first.test.', 'second.test.'].map((name) => ({
    zone_context: (name === 'first.test.' ? 'A' : 'B').repeat(43),
    id: name,
    name,
    role: 'owner',
    kind: 'native',
    capabilities: zoneCapabilities('native'),
    dnssec: false,
    rrsets: [],
  }))
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, zones) }),
  )
  for (const zone of zones)
    await page.route(`**${zonePath}/${zone.id}`, (route) =>
      route.fulfill({ json: zone }),
    )
  const mutations: { path: string; body: unknown }[] = []
  await page.route(`**${zonePath}/*/rrsets`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      'create.' + 'B'.repeat(43),
    )
    const body = route.request().postDataJSON()
    mutations.push({ path: new URL(route.request().url()).pathname, body })
    return route.fulfill({ json: body })
  })
  await page.goto(
    `/environments/${environmentId}/zones?server=${serverId}&zone=first.test.`,
  )
  await page.getByRole('button', { name: /second.test.*Primary DNS/ }).click()
  await expect(
    page.getByRole('heading', { name: 'second.test.', exact: true }),
  ).toBeVisible()
  await page.getByRole('button', { name: '+ RRset', exact: true }).click()
  await page.getByRole('textbox', { name: 'IPv4 address' }).fill('192.0.2.52')
  const { editor, save } = await expectDraftRecovery(page, 'browser Back', {
    dialog: 'New RRset — second.test. (Primary DNS)',
    field: 'Owner name',
    value: 'www',
    save: 'Create RRset',
    url: /zone=first.test\./,
    mutations,
  })
  await save.click()
  await expect(editor).toHaveCount(0)
  expect(mutations).toHaveLength(1)
  expect(mutations[0]?.path).toBe(`${zonePath}/second.test./rrsets`)
  expect(mutations[0]?.body).toMatchObject({
    name: 'www.second.test.',
    type: 'A',
    records: [{ content: '192.0.2.52' }],
  })
})

test.describe('connection drafts', () => {
  test.beforeEach(async ({ page }) => mockApplicationReads(page, true))
  const accountId = '77777777-7777-4777-8777-777777777777'
  test('saves a restored connection name without sending untouched settings or credentials', async ({
    page,
  }) => {
    await mockDNSReads(page)
    await mockEnvironmentCatalog(page, [
      { id: environmentId, name: 'Alpha', role: 'owner' },
    ])
    let server = {
      role: 'owner',
      id: accountId,
      environment_id: environmentId,
      name: 'Primary DNS',
      provider: 'fixture-dns',
      provider_name: 'Fixture DNS',
      settings: {
        base_url: 'https://dns.example.test',
        server_id: 'localhost',
      },
      credential_configured: true,
      configured_fields: ['base_url', 'server_id', 'api_key', 'ca_bundle_pem'],
      last_test_status: 'passed',
      last_test_code: 'ok',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    const writes: unknown[] = []
    await page.route(
      `**/api/v1/environments/${environmentId}/servers?*`,
      (route) =>
        route.fulfill({
          json: { items: [server], total: 1, limit: 100, offset: 0 },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${accountId}`,
      (route) => {
        const body = route.request().postDataJSON()
        writes.push(body)
        server = {
          ...server,
          ...body,
          configured_fields: server.configured_fields.filter(
            (field) => field !== 'ca_bundle_pem',
          ),
        }
        return route.fulfill(
          writes.length === 1
            ? { status: 503, json: uncertainWrite }
            : { json: server },
        )
      },
    )
    await page.goto(`/environments/${environmentId}/servers`)
    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    const sheet = page.getByRole('dialog', { name: 'Configure connection' })
    await sheet.getByRole('textbox', { name: 'Friendly name' }).fill('Changed')
    await sheet.getByRole('button', { name: 'Save connection' }).click()
    await expect(sheet.getByRole('alert')).toBeVisible()

    await sheet
      .getByRole('textbox', { name: 'Friendly name' })
      .fill('Primary DNS')
    await sheet.getByRole('button', { name: 'Save connection' }).click()
    await expect(sheet).not.toBeVisible()

    expect(writes).toEqual([{ name: 'Changed' }, { name: 'Primary DNS' }])
    expect(server.name).toBe('Primary DNS')
    expect(server.settings.server_id).toBe('localhost')
    expect(server.credential_configured).toBe(true)
    expect(server.configured_fields).not.toContain('ca_bundle_pem')
  })

  test('keeps the API key draft after an uncertain rotation', async ({
    page,
  }) => {
    await mockDNSReads(page)
    await mockEnvironmentCatalog(page, [
      { id: environmentId, name: 'Alpha', role: 'owner' },
    ])
    const server = {
      role: 'owner',
      id: accountId,
      environment_id: environmentId,
      name: 'Primary DNS',
      provider: 'fixture-dns',
      provider_name: 'Fixture DNS',
      settings: {
        base_url: 'https://dns.example.test',
        server_id: 'localhost',
      },
      credential_configured: true,
      configured_fields: ['base_url', 'server_id', 'api_key'],
      last_test_status: 'passed',
      last_test_code: 'ok',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    const changedKey = crypto.randomUUID()
    const writes: boolean[] = []
    await page.route(
      `**/api/v1/environments/${environmentId}/servers?*`,
      (route) =>
        route.fulfill({
          json: { items: [server], total: 1, limit: 100, offset: 0 },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${accountId}`,
      (route) => {
        if (route.request().method() === 'GET')
          return route.fulfill({ json: server })
        const body = route.request().postDataJSON()
        writes.push(
          Object.keys(body).length === 1 &&
            body.connection?.provider === 'fixture-dns' &&
            body.connection?.secrets?.api_key === changedKey,
        )
        return route.fulfill(
          writes.length === 1
            ? { status: 503, json: uncertainWrite }
            : { json: server },
        )
      },
    )

    await page.goto(`/environments/${environmentId}/servers`)
    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    const sheet = page.getByRole('dialog', { name: 'Configure connection' })
    const key = sheet.getByLabel('Replace API key (optional)')
    const save = sheet.getByRole('button', { name: 'Save connection' })
    await key.fill(changedKey)
    await save.click()
    await expect(sheet.getByRole('alert')).toBeVisible()
    await expect(key).toHaveValue(changedKey)
    expect(writes).toEqual([true])

    await save.click()
    await expect(sheet).not.toBeVisible()
    expect(writes).toEqual([true, true])
  })
})
