import { expect, type Page } from '@playwright/test'
import { problem, session } from './application'

export const uncertainWrite = {
  ...problem(503),
  code: 'dependency_unavailable',
  detail: 'The write result could not be confirmed.',
}

export async function expectDraftRecovery(
  page: Page,
  trigger: 'poll' | 'browser Back',
  draft: {
    dialog: string
    field: string
    value?: string
    save: string
    url: string | RegExp
    mutations: readonly unknown[]
  },
) {
  const editor = page.getByRole('dialog', {
    name: draft.dialog,
    includeHidden: true,
  })
  const field = editor.getByRole('textbox', {
    name: draft.field,
    includeHidden: true,
  })
  const value = draft.value ?? 'Unsaved draft'
  await field.fill(value)

  let sessionStatus = 503
  let failedChecks = 0
  await page.route('**/api/v1/session', (route) => {
    if (sessionStatus !== 200) {
      failedChecks++
      return route.fulfill({
        status: sessionStatus,
        json: problem(sessionStatus),
      })
    }
    return route.fulfill({ json: session })
  })
  if (trigger === 'browser Back') await page.goBack()
  else await page.clock.fastForward(31_000)
  await expect.poll(() => failedChecks).toBeGreaterThan(0)
  await page.clock.fastForward(2_000)
  await expect.poll(() => failedChecks).toBeGreaterThan(1)
  const verification = page.getByRole('dialog', {
    name: 'Session could not be verified',
  })
  await expect(verification).toBeVisible()
  await expect(page).toHaveURL(draft.url)
  await expect(field).toHaveValue(value)
  await page.keyboard.press('Escape')
  await expect(verification).toBeVisible()
  const retry = verification.getByRole('button', {
    name: 'Retry session check',
  })
  await expect(retry).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(
    verification.getByRole('button', { name: 'Sign out' }),
  ).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(retry).toBeFocused()
  const save = editor.getByRole('button', {
    name: draft.save,
    exact: true,
    includeHidden: true,
  })
  await expect(save.click({ timeout: 300 })).rejects.toThrow(/Timeout/)
  expect(draft.mutations).toHaveLength(0)

  sessionStatus = 200
  await retry.click()
  await expect(verification).toHaveCount(0)
  await expect(editor).toBeVisible()
  await expect(field).toHaveValue(value)
  expect(draft.mutations).toHaveLength(0)
  if (trigger === 'poll') {
    await expect(page).toHaveURL(draft.url)
    sessionStatus = 401
    await page.clock.fastForward(31_000)
    await expect(page).toHaveURL(/\/session\/ended\?reason=expired&redirect=/)
    await expect(editor).toHaveCount(0)
  }
  return { editor, save }
}
