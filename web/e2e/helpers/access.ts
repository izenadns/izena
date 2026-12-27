import type { Page } from '@playwright/test'
import { environmentId, mockApplicationReads } from './application'
import { mockEnvironmentCatalog } from './environment-catalog'

export const principal = '44444444-4444-4444-8444-444444444444'
export const prefix = `/api/v1/environments/${environmentId}`
export const principalLabel = 'Automation · automation@example.test'

export async function openGrant(page: Page) {
  await page.goto(`/environments/${environmentId}/access`)
  await page.getByRole('button', { name: 'Grant access', exact: true }).click()
  return page.getByRole('dialog')
}
export async function selectPrincipal(page: Page) {
  await page.getByRole('combobox', { name: 'Principal', exact: true }).click()
  await page.getByRole('option', { name: principalLabel, exact: true }).click()
}
export async function mockAccess(page: Page) {
  await mockApplicationReads(page, true)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route(`**${prefix}/grantable-identities?*`, (route) =>
    route.fulfill({
      json: {
        items: [
          {
            principal_kind: 'user',
            principal_id: principal,
            name: 'Automation',
            email: 'automation@example.test',
            status: 'active',
          },
        ],
        total: 1,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route(`**${prefix}/grants`, (route) => route.fulfill({ json: [] }))
}
