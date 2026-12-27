import { randomUUID } from 'node:crypto'
import { expect, type Page } from '@playwright/test'
import type { PersonalTokenGrant } from '../../src/lib/api/openapi.gen'
import { mockApplicationReads, session } from './application'

export async function mockTokenScopeNames(
  page: Page,
  target?: (index: number) => Pick<PersonalTokenGrant, 'parent' | 'item_id'>,
) {
  await mockApplicationReads(page)
  const environmentId = randomUUID()
  const name = 'Production'
  const tokens = Array.from({ length: 13 }, (_, index) => ({
    id: randomUUID(),
    user_id: session.user_id,
    name: `credential-${index + 1}`,
    created_at: '2026-01-01T00:00:00Z',
    status: 'active',
    disabled_at: null,
    grants: [
      {
        environment_id: environmentId,
        ...target?.(index),
        role: 'viewer',
      },
    ],
  }))
  const state = {
    waiting: false,
    tokenReads: 0,
  }
  const { promise: gate, resolve: release } = Promise.withResolvers<void>()
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/v1/users/me/tokens') {
      state.tokenReads++
      return route.fulfill({ json: tokens })
    }
    if (path !== '/api/v1/environments') return route.fallback()
    if (!target) {
      state.waiting = true
      await gate
    }
    return route.fulfill({
      json: {
        items: [{ id: environmentId, name, role: 'viewer' }],
        total: 1,
        limit: 100,
        offset: 0,
      },
    })
  })
  return { state, release, tokens, name, gate, environmentId }
}

export async function expectSecondPageDuringSearch(
  page: Page,
  fixture: Awaited<ReturnType<typeof mockTokenScopeNames>>,
) {
  await page.goto(
    `/tokens?q=${encodeURIComponent(fixture.name)}&page=2&pageSize=10`,
  )
  try {
    await expect
      .poll(() => fixture.state.waiting && fixture.state.tokenReads > 0)
      .toBe(true)
    await page.clock.runFor(1_000)
    await expect
      .poll(() => new URL(page.url()).searchParams.get('page'))
      .toBe('2')
    await expect(
      page.getByRole('status').filter({ hasText: 'Loading tokens…' }),
    ).toBeVisible()
    await expect(
      page.getByText('No tokens match the current filters.', { exact: true }),
    ).not.toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Previous', exact: true }),
    ).toBeDisabled()
  } finally {
    fixture.release()
  }
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
  await expect(
    page.getByText('credential-1', { exact: true }),
  ).not.toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
  await expect(
    page.getByRole('searchbox', { name: 'Search tokens', exact: true }),
  ).toHaveValue(fixture.name)
}

export async function expectSearchPageCorrection(
  page: Page,
  fixture: Awaited<ReturnType<typeof mockTokenScopeNames>>,
) {
  await page.goto(
    `/tokens?q=${encodeURIComponent(fixture.name)}&page=3&pageSize=10`,
  )
  try {
    await expect
      .poll(() => fixture.state.waiting && fixture.state.tokenReads > 0)
      .toBe(true)
    await page.clock.runFor(1_000)
    await expect
      .poll(() => new URL(page.url()).searchParams.get('page'))
      .toBe('3')
  } finally {
    fixture.release()
  }
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await expect(page.getByText('credential-11', { exact: true })).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
}

export async function unavailableTokenRow(
  page: Page,
  fixture: Awaited<ReturnType<typeof mockTokenScopeNames>>,
) {
  await page.goto('/tokens?q=Unavailable&page=2&pageSize=10')
  try {
    await expect.poll(() => fixture.state.waiting).toBe(true)
  } finally {
    fixture.release()
  }
  await expect(
    page.getByText('Showing 11–13 of 13', { exact: true }),
  ).toBeVisible()
  await expect
    .poll(() => new URL(page.url()).searchParams.get('page'))
    .toBe('2')
  return page.getByRole('row').filter({ hasText: 'credential-11' })
}
