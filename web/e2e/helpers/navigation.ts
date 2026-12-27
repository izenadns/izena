import { applicationName } from './application'
import { product } from './product'
import { expect, type Locator, type Page } from '@playwright/test'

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

export async function expectDisclosureNavigation(
  trigger: Locator,
  firstAction: Locator,
) {
  await expect(trigger).not.toHaveAttribute('aria-haspopup')
  await trigger.focus()
  await trigger.press('Enter')
  await expect(trigger).toHaveAttribute('aria-expanded', 'true')
  await trigger.press('Tab')
  await expect(firstAction).toBeFocused()
  await firstAction.press('Escape')
  await expect(trigger).toHaveAttribute('aria-expanded', 'false')
  await expect(trigger).toBeFocused()
}

export async function switchToBeta(page: Page, secondEnvironmentId: string) {
  const environmentSwitcher = page.getByRole('button', {
    name: /Environment.*Alpha/,
  })
  await expect(environmentSwitcher).toBeVisible()
  await environmentSwitcher.click()
  await page.getByRole('button', { name: /Beta/ }).click()
  await expect(page).toHaveURL(`/environments/${secondEnvironmentId}`)
  await expect(
    page.getByRole('heading', {
      name: product.emptyHeading ?? 'Beta',
      exact: true,
    }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: /Environment.*Beta/ }),
  ).toBeVisible()
  await page.reload()
  await expect(
    page.getByRole('button', { name: /Environment.*Beta/ }),
  ).toBeVisible()
  expect(
    await page.evaluate(
      (name) => localStorage.getItem(`${name}.selected-environment`),
      applicationName.toLowerCase(),
    ),
  ).toBe(secondEnvironmentId)
}
