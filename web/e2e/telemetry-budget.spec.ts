import { environmentId, mockPopulatedOverview } from './helpers/application'
import { telemetryFixture, mockTimestamp } from './helpers/telemetry'
import { expect, test } from '@playwright/test'

const directory = '/api/v1/environments'

test('directory and shell avoid unnecessary activity reads', async ({
  page,
}) => {
  const requests = await telemetryFixture(page)
  await page.goto('/environments')
  await expect(
    page.getByRole('heading', { name: 'Environments', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.filter((path) => path !== directory)).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  requests.length = 0
  await page.route(`**/api/v1/environments/${environmentId}/grants`, (route) =>
    route.fulfill({ json: [] }),
  )
  await page.goto(`/environments/${environmentId}/access`)
  await expect(
    page.getByRole('heading', { name: 'Access', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(
    requests.filter(
      (path) =>
        path !== directory && path !== `${directory}/${environmentId}/grants`,
    ),
  ).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(8)
})

test.describe('compact audit timestamps', () => {
  test.use({ timezoneId: 'America/Los_Angeles', locale: 'en-GB' })

  test('overview displays UTC outside the UTC timezone', async ({ page }) => {
    await telemetryFixture(page)
    await mockPopulatedOverview(page)
    await mockTimestamp(page, {
      action: 'environment.update',
      resource_type: 'environment',
      resource_name: 'Environment 1',
    })
    await page.goto(`/environments/${environmentId}`)
    await expect(page.getByText('23:30 UTC', { exact: true })).toBeVisible()
  })
})

test('directory pagination reads only environment metadata', async ({
  page,
}) => {
  const requests = await telemetryFixture(page, 21)
  await page.goto('/environments')
  await expect(
    page.getByRole('cell', { name: 'Environment 20', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.filter((path) => path !== directory)).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(6)
  requests.length = 0
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('cell', { name: 'Environment 21', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.filter((path) => path !== directory)).toEqual([])
  expect(requests.length).toBeLessThanOrEqual(2)

  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Delete environment', exact: true })
    .click()
  await expect(page.getByRole('dialog')).not.toBeVisible()
  await expect(
    page
      .getByRole('table', { name: 'Environments' })
      .getByText('Environment 1', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('cell', { name: 'Environment 20', exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('row').filter({ has: page.locator('td') }),
  ).toHaveCount(20)
  await expect(
    page.getByText('Showing 1–20 of 20', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('cell', { name: 'Environment 21', exact: true }),
  ).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Next', exact: true }),
  ).toBeDisabled()
})

test('overview reads one census and a bounded activity page', async ({
  page,
}) => {
  const requests = await telemetryFixture(page)
  await mockPopulatedOverview(page)
  const auditLimits: number[] = []
  await page.route(
    `**/api/v1/environments/${environmentId}/audit-events?*`,
    (route) => {
      auditLimits.push(
        Number(new URL(route.request().url()).searchParams.get('limit')),
      )
      return route.fulfill({ json: { items: [], next_cursor: null } })
    },
  )
  await page.goto(`/environments/${environmentId}`)
  await expect(
    page.getByRole('heading', { name: 'Environment 1', exact: true }),
  ).toBeVisible()
  await page.waitForLoadState('networkidle')
  expect(requests.length).toBeLessThanOrEqual(6)
  expect(auditLimits).toEqual([12])
  expect(requests.filter((path) => path.endsWith('/census'))).toHaveLength(1)
})
