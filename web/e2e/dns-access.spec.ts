import { expect, test, type Page } from '@playwright/test'
import { environmentId, problem } from './helpers/application'
import {
  mockAccess,
  principal,
  prefix,
  openGrant,
  selectPrincipal,
} from './helpers/access'

const firstServer = '22222222-2222-4222-8222-222222222222'
const secondServer = '33333333-3333-4333-8333-333333333333'
const zoneId = 'opaque/zone?one,two'
async function selectZoneScope(page: Page) {
  await page.getByRole('combobox', { name: 'Zone scope', exact: true }).click()
  await page
    .getByRole('option', { name: 'Selected zones', exact: true })
    .click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: /^Choose zones/ })
    .click()
}

test.beforeEach(async ({ page }) => {
  await mockAccess(page)
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: {
        items: [firstServer, secondServer].map((id, index) => ({
          role: 'viewer',
          id,
          environment_id: environmentId,
          name: index ? 'Second DNS' : 'First DNS',
          provider: 'fixture-dns',
          provider_name: 'Fixture DNS',
          settings: {
            base_url: 'https://dns.example.test',
            server_id: 'localhost',
          },
          credential_configured: true,
          configured_fields: ['base_url', 'server_id', 'api_key'],
          last_test_status: 'passed',
          created_at: '2026-01-01T00:00:00Z',
          updated_at: '2026-01-01T00:00:00Z',
        })),
        total: 2,
        limit: 100,
        offset: 0,
      },
    }),
  )
  for (const server of [firstServer, secondServer]) {
    await page.route(`**${prefix}/servers/${server}/zones`, (route) =>
      route.fulfill({
        json: {
          items: [
            {
              role: 'viewer',
              id: zoneId,
              name: 'same.example.',
              kind: 'native',
              serial: 1,
              rrsets: [],
            },
          ],
        },
      }),
    )
  }
})

test('loads additional zone choices without clearing the selected grant targets', async ({
  page,
}) => {
  const inventoryPath = `${prefix}/servers/${firstServer}/zones`
  const requests: (string | null)[] = []
  await page.route(
    (url) => url.pathname === inventoryPath,
    (route) => {
      const cursor = new URL(route.request().url()).searchParams.get('cursor')
      requests.push(cursor)
      if (cursor === 'more') {
        return route.fulfill({
          json: {
            items: [
              {
                id: 'next.test.',
                name: 'next.test.',
                kind: 'native',
                rrsets: [],
              },
            ],
          },
        })
      }
      return route.fulfill({
        json: {
          items: [
            { id: zoneId, name: 'first.test.', kind: 'native', rrsets: [] },
          ],
          next_cursor: 'more',
        },
      })
    },
  )

  const sheet = await openGrant(page)
  await selectZoneScope(page)
  const choose = sheet.getByRole('button', { name: /^Choose zones/ })
  await sheet.getByRole('checkbox', { name: 'first.test.' }).check()
  await choose.click()
  expect(requests).toEqual([null])
  await sheet.getByRole('button', { name: 'Load more zones' }).click()
  await expect(
    sheet.getByRole('button', { name: 'Load more zones' }),
  ).toHaveCount(0)
  await choose.click()
  await expect(
    sheet.getByRole('checkbox', { name: 'first.test.' }),
  ).toBeChecked()
  await expect(
    sheet.getByRole('checkbox', { name: 'next.test.' }),
  ).toBeVisible()
  expect(requests).toEqual([null, 'more'])
})

test('owner selects exact zone pairs, retains errors and removes a selected target', async ({
  page,
}) => {
  let fail = true
  let body: Record<string, unknown> | undefined
  let grants: unknown[] = []
  await page.route(`**${prefix}/grants`, (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({ json: grants })
    body = route.request().postDataJSON()
    if (fail)
      return route.fulfill({
        status: 503,
        json: problem(503, 'Authorization is temporarily unavailable.'),
      })
    grants = [{ ...body, principal_name: 'Automation' }]
    return route.fulfill({ status: 201, json: grants[0] })
  })
  const sheet = await openGrant(page)
  await selectPrincipal(page)
  await selectZoneScope(page)
  await expect(
    sheet.getByText('Previously selected zone', { exact: true }),
  ).toHaveCount(0)
  const first = sheet
    .getByRole('group', { name: 'First DNS', exact: true })
    .getByRole('checkbox', { name: 'same.example.' })
  const second = sheet
    .getByRole('group', { name: 'Second DNS', exact: true })
    .getByRole('checkbox', { name: 'same.example.' })
  await first.check()
  const search = sheet.getByRole('searchbox', { name: 'Search choose zones' })
  await search.fill('Second DNS')
  await expect(first).toHaveCount(0)
  await second.check()
  await search.clear()
  await expect(first).toBeChecked()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(
    sheet.getByText('Authorization is temporarily unavailable.'),
  ).toBeVisible()
  expect(body).toEqual({
    principal_kind: 'user',
    principal_id: principal,
    role: 'viewer',
    scope: 'selected_items',
    targets: [
      { parent: { kind: 'dns.server', id: firstServer }, item_id: zoneId },
      { parent: { kind: 'dns.server', id: secondServer }, item_id: zoneId },
    ],
  })
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await expect(second).toBeChecked()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  fail = false
  await sheet.getByRole('button', { name: 'Grant access', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  await expect(
    page.getByText('2 selected zones', { exact: true }),
  ).toBeVisible()
  let editBody: Record<string, unknown> | undefined
  await page.route(`**${prefix}/grants/user/${principal}/viewer`, (route) => {
    editBody = route.request().postDataJSON()
    const grant = { ...(grants[0] as object), ...editBody }
    grants = [grant]
    return route.fulfill({ json: grant })
  })
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await first.uncheck()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await sheet.getByRole('button', { name: 'Save zones', exact: true }).click()
  await expect(sheet).not.toBeVisible()
  expect(editBody).toEqual({
    role: 'viewer',
    scope: 'selected_items',
    targets: [
      { parent: { kind: 'dns.server', id: secondServer }, item_id: zoneId },
    ],
  })
})

test('reopening zone access selects the new server for the same zone name', async ({
  page,
}) => {
  await page.clock.install()
  let source = firstServer
  await page.route(`**${prefix}/grants`, (route) =>
    route.fulfill({
      json: [
        {
          principal_kind: 'user',
          principal_id: principal,
          principal_name: 'Automation',
          role: 'viewer',
          scope: 'selected_items',
          targets: [
            { parent: { kind: 'dns.server', id: source }, item_id: zoneId },
          ],
        },
      ],
    }),
  )
  await page.goto(`/environments/${environmentId}/access`)
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await expect(
    sheet
      .getByRole('group', { name: 'First DNS', exact: true })
      .getByRole('checkbox', { name: 'same.example.' }),
  ).toBeChecked()

  // A different administrator changed the target set without changing the role.
  source = secondServer
  await page.clock.fastForward(11_000)
  await page.evaluate(() => {
    window.dispatchEvent(new Event('offline'))
    window.dispatchEvent(new Event('online'))
  })
  await expect(sheet).not.toBeVisible()
  await page.getByRole('button', { name: 'Edit zones', exact: true }).click()
  await sheet.getByRole('button', { name: /^Choose zones/ }).click()
  await expect(
    sheet
      .getByRole('group', { name: 'Second DNS', exact: true })
      .getByRole('checkbox', { name: 'same.example.' }),
  ).toBeChecked()
})
