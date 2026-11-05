import type { Page } from '@playwright/test'

export async function openZoneActions(page: Page) {
  await page.getByRole('button', { name: 'More actions', exact: true }).click()
  return page.getByRole('group', { name: 'Zone actions', exact: true })
}
