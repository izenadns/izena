import { pick } from './helpers/audit'
import { product } from './helpers/product'
import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

import { mockApplicationReads, session } from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

const environment = '11111111-1111-4111-8111-111111111111'
const actorId = (index: number) =>
  `${String(index + 100).padStart(8, '0')}-3333-4333-8333-333333333333`
const auditPath = `/environments/${environment}/audit`

function auditEvent(pageName: string, status = 'succeeded') {
  return {
    id: `page-${pageName}`,
    environment_id: environment,
    actor_id: actorId(0),
    actor_kind: 'user',
    actor_name: 'Present event actor',
    action: 'environment.update',
    resource_type: 'environment',
    resource_id: `history-page-${pageName}`,
    status,
    details: {},
    created_at: '2026-01-01T00:00:00Z',
  }
}

async function mockAudit(page: Page) {
  await mockApplicationReads(page, true)
  const choices: URL[] = [],
    events: URL[] = [],
    directory: URL[] = []
  page.on('request', (request) => {
    const url = new URL(request.url())
    if (
      product.directory?.test(url.pathname) ||
      /^\/api\/v1\/(users|groups|service-accounts)(\/|$)/.test(url.pathname)
    )
      directory.push(url)
  })
  const state = {
    rejectSecond: false,
    failedChoiceRequests: 0,
    nextPageStatus: 0,
    thirdPage: false,
    slow: Promise.resolve(),
    slowStarted: false,
  }
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        ...session,
        user_id: actorId(0),
        email: 'review@example.test',
        display_name: 'Review',
      },
    }),
  )
  await page.route(
    `**/api/v1/environments/${environment}/**`,
    async (route) => {
      const url = new URL(route.request().url()),
        path = url.pathname
      if (path.endsWith('/audit-filter-choices')) {
        choices.push(url)
        const dimension = url.searchParams.get('dimension'),
          query = url.searchParams.get('q')
        if (query === 'slow') {
          state.slowStarted = true
          await state.slow
        }
        if (
          state.rejectSecond &&
          dimension === 'actor' &&
          url.searchParams.has('cursor')
        ) {
          state.failedChoiceRequests++
          return route.fulfill({
            status: 503,
            json: {
              type: 'about:blank',
              title: 'Unavailable',
              detail: 'Filter history unavailable',
              status: 503,
              errors: [],
            },
          })
        }
        const all =
          dimension === 'actor'
            ? [
                ...Array.from({ length: 101 }, (_, index) => ({
                  value: `user:${actorId(index)}`,
                  label:
                    index === 100
                      ? 'Deleted historical user'
                      : `Historical ${index}`,
                })),
                { value: 'system', label: 'System' },
              ]
            : dimension === 'action'
              ? [
                  { value: 'environment.update', label: 'environment.update' },
                  { value: 'environment.delete', label: 'environment.delete' },
                ]
              : [
                  { value: 'started', label: 'Started' },
                  { value: 'succeeded', label: 'Succeeded' },
                  { value: 'failed', label: 'Failed' },
                ]
        const filtered =
          query === 'narrow' && dimension === 'actor'
            ? all.slice(0, 1)
            : (query === 'slow' || query === 'fast') && dimension === 'actor'
              ? [
                  {
                    value: `user:${actorId(query === 'slow' ? 1 : 2)}`,
                    label: `${query} actor`,
                  },
                ]
              : all
        const cursor = url.searchParams.get('cursor'),
          offset = cursor ? 100 : 0
        return route
          .fulfill({
            json: {
              items: filtered.slice(offset, offset + 100),
              next_cursor:
                filtered.length > offset + 100 ? 'distinct-next' : null,
            },
          })
          .catch(() => {})
      }
      if (path.endsWith('/audit-events')) {
        events.push(url)
        const cursor = url.searchParams.get('cursor')
        const pageName =
          cursor === 'event-third' ? 'three' : cursor ? 'two' : 'one'
        if (url.searchParams.has('cursor') && state.nextPageStatus) {
          return route.fulfill({
            status: state.nextPageStatus,
            json: {
              type: 'about:blank',
              title: 'Audit request failed',
              detail: 'Audit page could not be read.',
              status: state.nextPageStatus,
              errors: [],
            },
          })
        }
        return route.fulfill({
          json: {
            items: [auditEvent(pageName)],
            next_cursor: cursor
              ? state.thirdPage && cursor === 'event-next'
                ? 'event-third'
                : null
              : 'event-next',
          },
        })
      }
      return route.fallback()
    },
  )
  await mockEnvironmentCatalog(page, [
    { id: environment, name: 'Alpha', role: 'owner' },
  ])
  return { choices, events, directory, state }
}

test('audit filters stay focused through pending results and recover from a failed search', async ({
  page,
}) => {
  await mockAudit(page)
  const failedSearch = Promise.withResolvers<void>()
  const failedSearchStarted = Promise.withResolvers<void>()
  const recoveredSearch = Promise.withResolvers<void>()
  const recoveredSearchStarted = Promise.withResolvers<void>()
  await page.route('**/audit-events?*', async (route) => {
    const query = new URL(route.request().url()).searchParams.get('q')
    if (query === 'needle') {
      failedSearchStarted.resolve()
      await failedSearch.promise
      return route.fulfill({
        status: 503,
        json: {
          status: 503,
          title: 'Unavailable',
          detail: 'Audit search is temporarily unavailable.',
          errors: [],
        },
      })
    }
    if (query === 'recovered') {
      recoveredSearchStarted.resolve()
      await recoveredSearch.promise
      return route.fulfill({
        json: { items: [auditEvent('recovered')], next_cursor: null },
      })
    }
    return route.fallback()
  })
  try {
    await page.goto(auditPath)
    const firstRow = page
      .getByRole('row')
      .filter({ hasText: 'history-page-one' })
    await expect(firstRow).toBeVisible()
    const search = page.getByPlaceholder('match resource or detail…')
    const next = page.getByRole('button', { name: 'Next', exact: true })
    const previous = page.getByRole('button', {
      name: 'Previous',
      exact: true,
    })
    const exportButton = page.getByRole('button', {
      name: 'Export loaded events',
      exact: true,
    })
    await search.fill('needle')
    await failedSearchStarted.promise
    await expect(page.getByText('Loading audit trail…')).toBeVisible()
    await expect(search).toBeFocused()
    await expect(firstRow).not.toBeVisible()
    await expect(exportButton).toBeDisabled()
    await expect(next).toBeDisabled()
    await expect(previous).toBeDisabled()
    failedSearch.resolve()
    await expect(
      page.getByRole('heading', { name: 'Audit trail is unavailable' }),
    ).toBeVisible()
    await expect(search).toBeFocused()
    await expect(search).toHaveValue('needle')
    await expect(exportButton).toBeDisabled()
    await expect(next).toBeDisabled()
    await expect(page.getByRole('table')).not.toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Clear filters', exact: true }),
    ).toBeEnabled()
    await search.fill('recovered')
    await recoveredSearchStarted.promise
    await expect(page.getByText('Loading audit trail…')).toBeVisible()
    await expect(search).toBeFocused()
    recoveredSearch.resolve()
    await expect(
      page.getByRole('row').filter({ hasText: 'history-page-recovered' }),
    ).toBeVisible()
    await expect(search).toBeFocused()
    await expect(page.getByRole('alert')).not.toBeVisible()
    await expect(exportButton).toBeEnabled()
  } finally {
    failedSearch.resolve()
    recoveredSearch.resolve()
    await page.unrouteAll({ behavior: 'wait' })
  }
})

for (const remaining of [0, 1, 2]) {
  test(`audit refresh keeps a valid selection with ${remaining} remaining pages`, async ({
    page,
  }) => {
    await page.clock.install()
    await mockAudit(page)
    let available = [auditEvent('one', 'started'), auditEvent('two', 'started')]
    let reads = 0
    await page.route('**/audit-events?*', (route) => {
      reads++
      const index = new URL(route.request().url()).searchParams.has('cursor')
        ? 1
        : 0
      return route.fulfill({
        json: {
          items: available.slice(index, index + 1),
          next_cursor: index + 1 < available.length ? 'event-next' : null,
        },
      })
    })
    const url = `${auditPath}?status=started`
    await page.goto(url)
    await expect(
      page.getByRole('row').filter({ hasText: 'history-page-one' }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Next', exact: true }).click()
    await expect(
      page.getByRole('row').filter({ hasText: 'history-page-two' }),
    ).toBeVisible()
    available = available.slice(0, remaining).map((event) => ({
      ...event,
      actor_name: 'Refreshed actor',
    }))
    await page.clock.fastForward(6_000)
    await page.evaluate(() =>
      window.dispatchEvent(new Event('visibilitychange')),
    )
    await expect.poll(() => reads).toBeGreaterThan(2)
    if (remaining === 0) {
      await expect(
        page.getByText('No events match the current filters.', { exact: true }),
      ).toBeVisible()
      await expect(page.getByRole('table')).not.toBeVisible()
    } else {
      const selected = remaining === 1 ? 'one' : 'two'
      await expect(
        page
          .getByRole('row')
          .filter({ hasText: `history-page-${selected}` })
          .getByText('Refreshed actor', { exact: true }),
      ).toBeVisible()
      await expect(
        page.getByText(`Showing ${remaining}–${remaining} of ${remaining}`, {
          exact: true,
        }),
      ).toBeVisible()
    }
    await expect(
      page.getByRole('button', { name: 'Previous', exact: true }),
    ).toBeEnabled({ enabled: remaining === 2 })
    await expect(
      page.getByRole('button', { name: 'Next', exact: true }),
    ).toBeDisabled()
    await expect(page).toHaveURL(url)
  })
}

test('an empty terminal audit page keeps the last matching page selected', async ({
  page,
}) => {
  await mockAudit(page)
  await page.route('**/audit-events?*', (route) => {
    const cursor = new URL(route.request().url()).searchParams.has('cursor')
    return route.fulfill({
      json: {
        items: cursor ? [] : [auditEvent('one', 'started')],
        next_cursor: cursor ? null : 'event-next',
      },
    })
  })
  const url = `${auditPath}?status=started`
  await page.goto(url)
  const first = page.getByRole('row').filter({ hasText: 'history-page-one' })
  await expect(first).toBeVisible()
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('button', { name: 'Next', exact: true }),
  ).toBeDisabled()
  await expect(first).toBeVisible()
  await expect(
    page.getByText('Showing 1–1 of 1', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Previous', exact: true }),
  ).toBeDisabled()
  await expect(page).toHaveURL(url)
})

test('a transient next-page failure keeps loaded events and retries the cursor', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  fixture.state.thirdPage = true
  await page.goto(auditPath)
  const firstRow = page.getByRole('row').filter({ hasText: 'history-page-one' })
  await expect(firstRow).toBeVisible()
  await pick(page, 'Actor', 'System')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('actor_kind'))
    .toBe('system')
  await expect(firstRow).toBeVisible()
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-two' }),
  ).toBeVisible()
  fixture.state.nextPageStatus = 503
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'Next audit page could not be loaded' }),
  ).toBeVisible()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-two' }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Previous', exact: true }).click()
  await expect(firstRow).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Export loaded events', exact: true }),
  ).toBeEnabled()
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toBeEnabled()
  fixture.state.nextPageStatus = 0
  let releaseRetry = () => {}
  const retryGate = new Promise<void>((resolve) => {
    releaseRetry = resolve
  })
  await page.route(
    `**/api/v1/environments/${environment}/audit-events?*`,
    async (route) => {
      if (
        new URL(route.request().url()).searchParams.get('cursor') ===
        'event-third'
      )
        await retryGate
      return route.fallback()
    },
  )
  await page
    .getByRole('button', { name: 'Retry next page', exact: true })
    .click()
  await expect(
    page.getByRole('button', { name: 'Retry next page', exact: true }),
  ).toBeDisabled()
  await expect(firstRow).toBeVisible()
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toContainText('System')
  releaseRetry()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-three' }),
  ).toBeVisible()
  await expect(page.getByRole('alert')).not.toBeVisible()
  await expect(page).toHaveURL(/actor_kind=system/)
  await page.getByRole('button', { name: 'Previous', exact: true }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-two' }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Previous', exact: true }).click()
  await expect(firstRow).toBeVisible()
})

test('a denied next audit page does not retain the protected table', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  fixture.state.nextPageStatus = 403
  await page.goto(auditPath)
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-one' }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('heading', {
      name: 'Audit trail is unavailable',
      exact: true,
    }),
  ).toBeVisible()
  await expect(page.getByRole('table')).not.toBeVisible()
  await expect(
    page.getByRole('button', { name: 'Export loaded events', exact: true }),
  ).toBeDisabled()
})
test('retains a missing parent and distinguishes historical labels from the aggregate filter', async ({
  page,
}) => {
  const { directory, events } = await mockAudit(page)
  const field = product.parentLabel ?? 'Parent'
  const all = `All ${field.toLowerCase()}s`
  const missing = `fixture:${actorId(6)}`
  const choices = [all, `${all} · 1`, 'Primary', 'Primary', 'Primary · 1'].map(
    (label, index) => ({ value: `fixture:${actorId(index)}`, label }),
  )
  await page.route('**/audit-filter-choices?*', (route) => {
    if (
      new URL(route.request().url()).searchParams.get('dimension') !== 'parent'
    )
      return route.fallback()
    return route.fulfill({ json: { items: choices, next_cursor: null } })
  })
  const trigger = page.getByRole('combobox', { name: field, exact: true })
  await page.goto(auditPath)
  await expect(trigger).toContainText(all)
  await page.goto(`${auditPath}?parent=${encodeURIComponent(missing)}`)
  await expect(page.getByText('history-page-one')).toBeVisible()
  expect(events.at(-1)?.searchParams.get('parent')).toBe(missing)
  expect(events.at(-1)?.searchParams.has('item_id')).toBe(false)
  await expect(trigger).toContainText(`${field} (name unavailable)`)
  await trigger.click()
  const options = page.getByRole('option')
  await expect(options).toHaveCount(choices.length + 2)
  const labels = await options.allTextContents()
  expect(new Set(labels).size).toBe(labels.length)
  expect(labels[0]).toBe(all)
  await page.keyboard.press('Escape')
  for (const [index, choice] of choices.entries()) {
    await pick(page, field, labels[index + 1]!)
    await expect
      .poll(() => new URL(page.url()).searchParams.get('parent'))
      .toBe(choice.value)
  }
  await pick(page, field, all)
  await expect
    .poll(() => new URL(page.url()).searchParams.has('parent'))
    .toBe(false)
  await expect(trigger).toContainText(all)
  expect(directory).toHaveLength(0)
})

test('identical historical actor labels select distinct subjects', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  const actors = [0, 1].map((index) => ({
    value: `user:${actorId(index)}`,
    label: 'Former member',
  }))
  await page.route('**/audit-filter-choices?*', (route) =>
    new URL(route.request().url()).searchParams.get('dimension') === 'actor'
      ? route.fulfill({ json: { items: actors, next_cursor: null } })
      : route.fallback(),
  )
  await page.goto(auditPath)
  for (const index of [0, 1]) {
    await pick(page, 'Actor', `Former member · User · ${index + 1}`)
    await expect
      .poll(() => fixture.events.at(-1)?.searchParams.get('actor'))
      .toBe(actorId(index))
  }
})

test('resource searches preserve literal all and words beginning with it', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  await page.goto(auditPath)
  const resource = page.getByRole('searchbox', {
    name: 'Resource',
    exact: true,
  })
  await expect(resource).toBeVisible()
  await resource.fill('all')
  await expect(resource).toHaveValue('all')
  await expect.poll(() => new URL(page.url()).searchParams.get('q')).toBe('all')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('q'))
    .toBe('all')
  await resource.fill('')
  for (const prefix of ['a', 'al', 'all', 'allocation']) {
    await resource.fill(prefix)
    await expect(resource).toHaveValue(prefix)
    await expect
      .poll(() => new URL(page.url()).searchParams.get('q'))
      .toBe(prefix)
  }
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('q'))
    .toBe('allocation')
  await resource.fill('')
  await expect.poll(() => new URL(page.url()).searchParams.has('q')).toBe(false)
})

test('complete historical choices are independent of event cursors, page size and live directories', async ({
  page,
}) => {
  await page.clock.setFixedTime(new Date('2026-01-01T00:00:00Z'))
  const fixture = await mockAudit(page)
  await page.goto(auditPath)
  for (const name of ['Actor', 'Action', 'Result'])
    await expect(
      page.getByRole('combobox', { name, exact: true }),
    ).toBeEnabled()
  expect(fixture.directory).toHaveLength(0)
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page
      .getByRole('row')
      .filter({ has: page.locator('td') })
      .filter({ hasText: 'history-page-two' }),
  ).toBeVisible()
  await expect(
    page.getByText('Showing 2–2 of 2', { exact: true }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Previous', exact: true }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-one' }),
  ).toBeVisible()
  await expect(
    page.getByText('Showing 1–1 of 2', { exact: true }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-two' }),
  ).toBeVisible()
  await page.getByRole('button', { name: 'Clear filters', exact: true }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-one' }),
  ).toBeVisible()
  await pick(page, 'Items per page', '50')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('limit'))
    .toBe('50')
  for (const name of ['Actor', 'Action', 'Result'])
    await expect(
      page.getByRole('combobox', { name, exact: true }),
    ).toBeEnabled()
  expect(fixture.choices).toHaveLength(0)
  await page.getByRole('combobox', { name: 'Actor', exact: true }).click()
  await expect.poll(() => fixture.choices.length).toBe(2)
  expect(
    fixture.choices.every(
      (url) => url.searchParams.get('dimension') === 'actor',
    ),
  ).toBe(true)
  await page.keyboard.type('Deleted')
  await expect(
    page.getByRole('option', {
      name: /Deleted historical user/,
    }),
  ).toBeFocused()
  await page.keyboard.press('Enter')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('actor'))
    .toBe(actorId(100))
  expect(fixture.events.at(-1)?.searchParams.get('actor_kind')).toBe('user')
  expect(
    fixture.choices
      .filter((url) => url.searchParams.get('dimension') === 'actor')
      .every(
        (url) =>
          !url.searchParams.has('actor') && !url.searchParams.has('actor_kind'),
      ),
  ).toBe(true)
  expect(
    fixture.choices.every(
      (url) =>
        url.searchParams.get('limit') === '100' &&
        url.searchParams.get('cursor') !== 'event-next',
    ),
  ).toBe(true)

  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('cursor'))
    .toBe('event-next')
  await pick(page, 'Action', 'environment.update')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('action'))
    .toBe('environment.update')
  expect(fixture.events.at(-1)?.searchParams.has('cursor')).toBe(false)
  expect(fixture.events.at(-1)?.searchParams.get('actor')).toBe(actorId(100))
})

test('exports only loaded audit events without requesting the remaining history', async ({
  page,
}) => {
  await page.clock.setFixedTime(new Date('2026-01-01T00:00:00Z'))
  const fixture = await mockAudit(page)
  await page.goto(auditPath)
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-one' }),
  ).toBeVisible()
  const requests = fixture.events.length
  const firstDownload = page.waitForEvent('download')
  await page
    .getByRole('button', { name: 'Export loaded events', exact: true })
    .click()
  const initialCsv = await readFile(
    (await (await firstDownload).path())!,
    'utf8',
  )
  expect(initialCsv).toContain('history-page-one')
  expect(initialCsv).not.toContain('history-page-two')
  expect(fixture.events).toHaveLength(requests)

  await page.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(
    page.getByRole('row').filter({ hasText: 'history-page-two' }),
  ).toBeVisible()
  const secondDownload = page.waitForEvent('download')
  await page
    .getByRole('button', { name: 'Export loaded events', exact: true })
    .click()
  const loadedCsv = await readFile(
    (await (await secondDownload).path())!,
    'utf8',
  )
  expect(loadedCsv).toContain('history-page-one')
  expect(loadedCsv).toContain('history-page-two')
  expect(fixture.events).toHaveLength(requests + 1)
})

test('context narrowing retains an excluded selection and system actor filtering has no UUID', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  await page.goto(auditPath)
  await pick(page, 'Actor', /Deleted historical user/)
  await page
    .getByRole('searchbox', { name: 'Resource', exact: true })
    .fill('narrow')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('q'))
    .toBe('narrow')
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toContainText('User (name unavailable)')
  await page.getByRole('searchbox', { name: 'Resource', exact: true }).fill('')
  await expect.poll(() => new URL(page.url()).searchParams.has('q')).toBe(false)
  await pick(page, 'Actor', 'System')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('actor_kind'))
    .toBe('system')
  expect(fixture.events.at(-1)?.searchParams.has('actor')).toBe(false)
  await expect(page).toHaveURL(/actor_kind=system/)
})

test('a failed later choice page never exposes a partial catalog and retry recovers without hiding events', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  fixture.state.rejectSecond = true
  await page.goto(auditPath)
  await page.getByRole('combobox', { name: 'Actor', exact: true }).click()
  await expect.poll(() => fixture.state.failedChoiceRequests).toBeGreaterThan(0)
  await page.keyboard.press('Escape')
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'Audit filters are unavailable' }),
  ).toBeVisible()
  await expect(
    page
      .getByRole('row')
      .filter({ has: page.locator('td') })
      .filter({ hasText: 'history-page-one' }),
  ).toBeVisible()
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toBeDisabled()
  fixture.state.rejectSecond = false
  await page.getByRole('button', { name: 'Retry filters', exact: true }).click()
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toBeEnabled()
  await expect(page.getByRole('alert')).not.toBeVisible()
  await pick(page, 'Actor', /Deleted historical user/)
})

test('obsolete contextual choice requests abort and cannot overwrite newer choices', async ({
  page,
}) => {
  const fixture = await mockAudit(page)
  let releaseSlow = () => {}
  fixture.state.slow = new Promise<void>((resolve) => {
    releaseSlow = resolve
  })
  const aborted: string[] = []
  page.on('requestfailed', (request) => {
    if (
      request.url().includes('audit-filter-choices') &&
      request.url().includes('q=slow')
    )
      aborted.push(request.url())
  })
  await page.goto(auditPath)
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toBeEnabled()
  await page.getByRole('combobox', { name: 'Actor', exact: true }).click()
  await expect(
    page.getByRole('option', { name: 'All actors', exact: true }),
  ).toBeVisible()
  await page.keyboard.press('Escape')
  await page
    .getByRole('searchbox', { name: 'Resource', exact: true })
    .fill('slow')
  await expect.poll(() => fixture.state.slowStarted).toBe(true)
  await page
    .getByRole('searchbox', { name: 'Resource', exact: true })
    .fill('fast')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('q'))
    .toBe('fast')
  await expect.poll(() => aborted.length).toBeGreaterThan(0)
  releaseSlow()
  await pick(page, 'Actor', 'fast actor · User')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('actor'))
    .toBe(actorId(2))
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toContainText('fast actor · User')
})

test('a pending event cursor cannot advance the new filter context', async ({
  page,
}) => {
  await mockAudit(page)
  let release = () => {}
  const gate = new Promise<void>((resolve) => {
    release = resolve
  })
  let complete = () => {}
  const completed = new Promise<void>((resolve) => {
    complete = resolve
  })
  await page.route(
    `**/api/v1/environments/${environment}/audit-events?*`,
    async (route) => {
      const url = new URL(route.request().url())
      if (!url.searchParams.has('cursor')) {
        if (url.searchParams.get('actor_kind') === 'system')
          return route.fulfill({
            json: {
              items: [auditEvent('filtered')],
              next_cursor: 'event-next',
            },
          })
        return route.fallback()
      }
      await gate
      await route
        .fulfill({ json: { items: [], next_cursor: null } })
        .catch(() => {})
      complete()
    },
  )
  await page.goto(auditPath)
  await expect(
    page.getByRole('combobox', { name: 'Actor', exact: true }),
  ).toBeEnabled()
  const pendingRequest = page.waitForRequest((request) => {
    const url = new URL(request.url())
    return (
      url.pathname.endsWith('/audit-events') && url.searchParams.has('cursor')
    )
  })
  await page.getByRole('button', { name: 'Next', exact: true }).click()
  const request = await pendingRequest
  await pick(page, 'Actor', 'System')
  const filtered = page
    .getByRole('row')
    .filter({ hasText: 'history-page-filtered' })
  await expect(filtered).toBeVisible()
  release()
  await completed
  const response = await request.response()
  if (response) await response.finished()
  await expect(filtered).toBeVisible()
  await expect(
    page.getByText('Showing 1–1 of 1+', { exact: true }),
  ).toBeVisible()
})

test('long historical labels wrap inside the mobile popup and remain keyboard-selectable', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 667 })
  const fixture = await mockAudit(page)
  const label = `Avery ${'a'.repeat(200)} · retired.person@example.test`
  await page.route(
    `**/api/v1/environments/${environment}/audit-filter-choices?*`,
    (route) => {
      if (
        new URL(route.request().url()).searchParams.get('dimension') !== 'actor'
      )
        return route.fallback()
      return route.fulfill({
        json: {
          items: [{ value: `user:${actorId(100)}`, label }],
          next_cursor: null,
        },
      })
    },
  )
  await page.goto(auditPath)
  const trigger = page.getByRole('combobox', { name: 'Actor', exact: true })
  await expect(trigger).toBeEnabled()
  await trigger.click()
  const popup = page.getByRole('listbox')
  const option = page.getByRole('option', {
    name: /^Avery/,
  })
  const bounds = await popup.boundingBox()
  expect(bounds).not.toBeNull()
  expect(bounds!.x).toBeGreaterThanOrEqual(0)
  expect(bounds!.y).toBeGreaterThanOrEqual(0)
  expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(375)
  expect(bounds!.y + bounds!.height).toBeLessThanOrEqual(667)
  await expect(option).toContainText(label)
  const metrics = await option.evaluate((element) => ({
    width: element.clientWidth,
    scrollWidth: element.scrollWidth,
    height: element.getBoundingClientRect().height,
    lineHeight: parseFloat(getComputedStyle(element).lineHeight),
  }))
  expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.width)
  expect(metrics.height).toBeGreaterThan(metrics.lineHeight * 2)
  await page.keyboard.type('Avery')
  await expect(option).toBeFocused()
  await page.keyboard.press('Enter')
  await expect
    .poll(() => fixture.events.at(-1)?.searchParams.get('actor'))
    .toBe(actorId(100))
})

for (const width of [375, 1280]) {
  test(`audit table keeps context visible and details continuous at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 800 })
    await mockAudit(page)
    await page.route('**/api/v1/**/audit-events?*', (route) =>
      route.fulfill({
        json: {
          items: [
            {
              id: 'compact-review-event',
              environment_id: environment,
              environment_name: 'Default',
              actor_id: actorId(0),
              actor_kind: 'user',
              actor_name: 'Avery Reviewer',
              action: 'access.grant.create',
              resource_type: 'grant',
              resource_id: actorId(1),
              resource_name: 'Primary',
              status: 'succeeded',
              details: {
                environment_name: 'Default',
                resource_type: 'grant',
                resource_name: 'Primary',
                review_note: 'Historical context preserved',
              },
              created_at: '2026-01-01T00:00:00Z',
            },
          ],
          next_cursor: null,
        },
      }),
    )
    await page.goto(auditPath)
    const row = page.getByRole('row').filter({ has: page.locator('td') })
    for (const key of ['environment_name', 'resource_type', 'resource_name'])
      await expect(row.getByText(key, { exact: true })).toBeVisible()
    await row.locator('summary').click()
    const details = row.locator('details')
    await expect(details.getByText('event_id', { exact: true })).toBeVisible()
    await expect(
      details.getByText('review_note', { exact: true }),
    ).toBeVisible()
    await expect(
      details.getByText('environment_name', { exact: true }),
    ).toHaveCount(0)
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(width)
  })
}
test('audit uses compact shared rows with keyboard-accessible technical details', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await mockAudit(page)
  await page.route('**/api/v1/**/audit-events?*', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: 'readable-review-event',
            environment_id: environment,
            actor_id: actorId(0),
            actor_kind: 'user',
            actor_name: 'Avery Reviewer',
            action: 'access.grant.update',
            resource_type: 'grant',
            resource_id: 'resource-id',
            status: 'failed',
            error_code: 'invalid_request',
            details: {
              error_detail: 'The grant request is invalid',
              parent_name: 'Historic collection',
              item_name: 'Archived entry',
              review_note: 'Historical context preserved',
            },
            created_at: '2026-01-01T00:00:00Z',
          },
        ],
        next_cursor: null,
      },
    }),
  )
  await page.goto(auditPath)
  const row = page.getByRole('row').filter({ has: page.locator('td') })
  await expect(row.getByText('Avery Reviewer')).toBeVisible()
  await expect(
    row.locator('p').filter({ hasText: /^The grant request is invalid$/ }),
  ).toBeVisible()
  const note = row.getByText('Historical context preserved')
  await expect(note).not.toBeVisible()
  const summary = row.locator('summary')
  await summary.focus()
  await summary.press('Enter')
  await expect(note).toBeVisible()
  for (const key of ['parent_name', 'item_name']) {
    await expect(row.getByText(key, { exact: true })).toBeVisible()
    await expect(
      row.locator('details').getByText(key, { exact: true }),
    ).toHaveCount(0)
  }
  await expect(row.getByText(actorId(0), { exact: true })).toBeVisible()
  await summary.press('Space')
  await expect(note).not.toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
})

for (const width of [375, 1280]) {
  test(`audit keeps column boundaries stable through disclosure and pagination at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 800 })
    await mockAudit(page)
    const diagnostic = 'authoritative-response-'.repeat(80)
    await page.route('**/api/v1/**/audit-events?*', (route) => {
      const next = new URL(route.request().url()).searchParams.has('cursor')
      return route.fulfill({
        json: {
          items: [
            {
              id: next ? 'second-event' : 'first-event',
              environment_id: environment,
              environment_name: 'Alpha',
              actor_id: actorId(0),
              actor_kind: 'user',
              actor_name: next
                ? 'An unusually long historical actor name for this event'
                : 'Avery',
              actor_email: next
                ? 'historical-directory-identity@example.test'
                : 'avery@example.test',
              action: next
                ? 'service_account.token.issue'
                : 'environment.update',
              resource_type: 'environment',
              resource_id: next
                ? 'a-different-resource-identifier'
                : 'resource-id',
              status: next ? 'failed' : 'succeeded',
              error_code: next ? 'operation_failed' : null,
              details: { diagnostic },
              created_at: '2026-01-01T00:00:00Z',
            },
          ],
          next_cursor: next ? null : 'second-event',
        },
      })
    })
    await page.goto(auditPath)
    const row = page.getByRole('row').filter({ has: page.locator('td') })
    await expect(row.getByText('Avery', { exact: true })).toBeVisible()
    expect(
      await row
        .getByText('succeeded', { exact: true })
        .evaluate((label) => label.scrollWidth <= label.clientWidth),
    ).toBe(true)
    const boundaries = () =>
      page.getByRole('columnheader').evaluateAll((heads) => {
        const start = heads[0]!.getBoundingClientRect().left
        return heads.map((head) => {
          const box = head.getBoundingClientRect()
          return { left: box.left - start, width: box.width }
        })
      })
    const initial = await boundaries()
    await row.locator('summary').click()
    await expect(row.getByText(diagnostic, { exact: true })).toBeVisible()
    expect(await boundaries()).toEqual(initial)
    await page.getByRole('button', { name: 'Next', exact: true }).click()
    await expect(
      row.getByText('a-different-resource-identifier', { exact: true }),
    ).toBeVisible()
    expect(await boundaries()).toEqual(initial)
    await expect(page.getByRole('columnheader')).toHaveText([
      'Time',
      'Actor',
      'Action',
      'Result',
      'Resource',
    ])
    const resource = row.getByRole('cell').last()
    const error = resource.getByText('operation failed', {
      exact: true,
    })
    await expect(error).toBeVisible()
    const errorBox = (await error.boundingBox())!
    expect(errorBox.y + errorBox.height).toBeLessThanOrEqual(
      (await resource
        .getByText('environment_name', { exact: true })
        .boundingBox())!.y,
    )
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(width)
  })
}
