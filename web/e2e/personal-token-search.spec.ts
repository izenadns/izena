import { randomUUID } from 'node:crypto'
import { expect, test } from '@playwright/test'
import { mockApplicationReads, session } from './helpers/application'

import {
  mockTokenScopeNames,
  expectSecondPageDuringSearch,
  expectSearchPageCorrection,
  unavailableTokenRow,
} from './helpers/token-search'
test(`personal-token search preserves page two while environment names load`, async ({
  page,
}) => {
  await page.clock.install()
  const fixture = await mockTokenScopeNames(page)
  await expectSecondPageDuringSearch(page, fixture)
})

test('unfiltered personal tokens do not wait for permission names', async ({
  page,
}) => {
  const fixture = await mockTokenScopeNames(page)
  await page.goto('/tokens?page=2&pageSize=10')
  try {
    await expect.poll(() => fixture.state.waiting).toBe(true)
    await expect(
      page.getByText('Showing 11–13 of 13', { exact: true }),
    ).toBeVisible()
    await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Previous', exact: true }),
    ).toBeEnabled()
    await expect
      .poll(() => new URL(page.url()).searchParams.get('page'))
      .toBe('2')
  } finally {
    fixture.release()
  }
})

test('personal-token search settles missing environments', async ({ page }) => {
  const fixture = await mockTokenScopeNames(page)
  const lostEnvironment = randomUUID()
  for (const token of fixture.tokens)
    token.grants.push({ ...token.grants[0]!, environment_id: lostEnvironment })
  const row = await unavailableTokenRow(page, fixture)
  await expect(row).toContainText(
    `Unavailable environment · ${lostEnvironment}`,
  )
})

test('personal-token search corrects an out-of-range page after names resolve', async ({
  page,
}) => {
  await page.clock.install()
  const fixture = await mockTokenScopeNames(page)
  await expectSearchPageCorrection(page, fixture)
})

test('browser Back restores personal-token search and pagination together', async ({
  page,
}) => {
  await page.clock.install()
  await mockApplicationReads(page)
  const tokens = Array.from({ length: 13 }, (_, index) => ({
    id: randomUUID(),
    user_id: session.user_id,
    name: 'credential-' + (index + 1),
    created_at: '2026-01-01T00:00:00Z',
    status: 'disabled',
    grants: [],
  }))
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: tokens }),
  )
  const url = '/tokens?q=Disabled&page=2&pageSize=10'
  await page.goto(url)
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await page
    .getByRole('button', { name: 'Open session menu', exact: true })
    .click()
  await page
    .getByRole('button', { name: 'Personal tokens', exact: true })
    .click()
  const search = page.getByRole('searchbox', {
    name: 'Search tokens',
    exact: true,
  })
  await expect(search).toHaveValue('')
  await search.focus()
  await page.keyboard.type('credential-1')
  await expect
    .poll(() => new URL(page.url()).searchParams.get('q'))
    .toBe('credential-1')
  await page.clock.runFor(500)
  await expect(
    page.getByText('Showing 1–5 of 5', { exact: true }),
  ).toBeVisible()
  await page.goBack()
  await page.clock.runFor(1_000)
  await expect(search).toHaveValue('Disabled')
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
})

for (const kind of ['empty', 'inherited'] as const) {
  test(`personal-token search does not wait for names for ${kind} tokens`, async ({
    page,
  }) => {
    const fixture = await mockTokenScopeNames(page)
    if (kind === 'empty') fixture.tokens.length = 0
    else for (const token of fixture.tokens) token.grants.length = 0
    await page.goto('/tokens?q=credential&page=2&pageSize=10')
    try {
      await expect.poll(() => fixture.state.waiting).toBe(true)
      if (kind === 'empty') {
        await expect(
          page.getByText('No personal tokens issued.', { exact: true }),
        ).toBeVisible()
        await expect
          .poll(() => new URL(page.url()).searchParams.has('page'))
          .toBe(false)
      } else {
        await expect(
          page.getByText('Showing 11–13 of 13', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByText('credential-11', { exact: true }),
        ).toBeVisible()
        await expect
          .poll(() => new URL(page.url()).searchParams.get('page'))
          .toBe('2')
      }
    } finally {
      fixture.release()
    }
  })
}

test('a token request failure remains recoverable while permission names load', async ({
  page,
}) => {
  const fixture = await mockTokenScopeNames(page)
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({
      status: 503,
      json: {
        status: 503,
        title: 'Unavailable',
        detail: 'Token service unavailable',
        errors: [],
      },
    }),
  )
  await page.goto('/tokens?q=Production&page=2&pageSize=10')
  try {
    await expect.poll(() => fixture.state.waiting).toBe(true)
    await expect(
      page.getByText('Tokens could not be loaded.', { exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Refresh tokens', exact: true }),
    ).toBeEnabled()
  } finally {
    fixture.release()
  }
})

test('token search matches status and corrects an out-of-range page', async ({
  page,
}) => {
  await mockApplicationReads(page)
  const tokens = Array.from({ length: 12 }, (_, index) => ({
    id: randomUUID(),
    user_id: session.user_id,
    name: 'Report ' + (index + 1),
    created_at: '2026-01-01T00:00:00Z',
    status: index === 0 ? 'provisioning' : 'disabled',
    grants: [],
  }))
  await page.route('**/api/v1/users/me/tokens', (route) =>
    route.fulfill({ json: tokens }),
  )
  await page.goto('/tokens?q=Disabled&page=3&pageSize=10')
  await expect(
    page.getByText('Showing 11–11 of 11', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('Report 12', { exact: true })).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')

  await page.goto('/tokens?q=Disabled&state=provisioning')
  await expect(
    page.getByText('No tokens match the current filters.'),
  ).toBeVisible()

  await page.goto('/tokens?q=1+provisioning')
  await expect(
    page.getByText('No tokens match the current filters.'),
  ).toBeVisible()

  await page.goto('/tokens?q=provisioning')
  await expect(page.getByText('Report 1', { exact: true })).toBeVisible()

  await page.goto('/tokens?q=Pending+setup')
  await expect(page.getByText('Report 1', { exact: true })).toBeVisible()
  await page.reload()
  const search = page.getByRole('searchbox', { name: 'Search tokens' })
  await expect(search).toHaveValue('Pending setup')
  await expect(
    page.getByText('Showing 1–1 of 1', { exact: true }),
  ).toBeVisible()
})
