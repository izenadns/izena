import { expect, type Page } from '@playwright/test'
export async function pick(page: Page, field: string, option: RegExp | string) {
  const trigger = page.getByRole('combobox', { name: field, exact: true })
  await expect(trigger).toBeEnabled()
  await trigger.click()
  await page
    .getByRole('option', { name: option, exact: typeof option === 'string' })
    .click()
}
