import { expect, type Page } from '@playwright/test'

export async function expectBlockedBackNavigation(page: Page) {
  const original = page.url()
  const attempted = await page.evaluate(
    () =>
      new Promise<string>((resolve) => {
        window.addEventListener('popstate', () => resolve(location.href), {
          once: true,
        })
        window.history.back()
      }),
  )
  expect(attempted).not.toBe(original)
  await expect(page).toHaveURL(original)
}
