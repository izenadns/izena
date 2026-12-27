import { randomUUID } from 'node:crypto'
import {
  mockApplicationReads,
  mockEmptyDirectory,
  session,
  environmentId,
} from './helpers/application'

import {
  layoutFixture,
  expectTableScroll,
  expectFirstRowBelowHeader,
  expectIndexMetadata,
  expectTreemapLayout,
  expectPointerTooltip,
  compactViewports,
  dashboardViewports,
  sectionLayout,
  expectInDocument,
} from './helpers/layout'
import { expect, test } from '@playwright/test'
import { product } from './helpers/product'
for (const width of [320, 1024]) {
  test(`global navigation contains the Identities link at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 })
    await layoutFixture(page)
    await page.goto('/')
    const header = page.getByRole('banner')
    expect((await header.boundingBox())!.height).toBe(44)
    const environment = header.getByRole('button', {
      name: 'Environment Environment 1',
      exact: true,
    })
    const sheet = page.getByRole('dialog', { name: 'Navigation' })
    const navigation = width < 1024 ? sheet : header
    if (width < 1024) {
      await expect(environment).toHaveCount(0)
      await expect(
        header.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
      await header
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
      await expect(sheet).toBeVisible()
    }
    const primary = navigation.getByRole('navigation', {
      name: 'Primary navigation',
      exact: true,
    })
    await expect(
      primary.getByRole('link', { name: 'Overview', exact: true }),
    ).toBeVisible()
    await expect(
      primary.getByRole('link', { name: 'Identities', exact: true }),
    ).toHaveCount(0)
    const global = navigation.getByRole('navigation', {
      name: 'Global navigation',
      exact: true,
    })
    const identities = global.getByRole('link', {
      name: 'Identities',
      exact: true,
    })
    await expect(identities).toBeInViewport({ ratio: 1 })
    if (width >= 1024) {
      await expect(environment).toBeVisible()
      const profile = header.getByRole('button', { name: 'Open session menu' })
      const envBox = (await environment.boundingBox())!,
        globalBox = (await identities.boundingBox())!,
        profileBox = (await profile.boundingBox())!
      expect(globalBox.x + globalBox.width).toBeLessThanOrEqual(envBox.x)
      expect(envBox.x + envBox.width).toBeLessThanOrEqual(profileBox.x)
    } else {
      for (const name of ['Audit', ...product.environmentLinks]) {
        await expect(
          primary.getByRole('link', { name, exact: true }),
        ).toBeVisible()
      }
      const disclosure = global.getByRole('button', {
        name: 'Environment Environment 1',
        exact: true,
      })
      const manage = global.getByRole('link', {
        name: 'Manage environments',
        exact: true,
      })
      expect((await identities.boundingBox())!.y).toBeLessThan(
        (await disclosure.boundingBox())!.y,
      )
      await expect(manage).toBeVisible()
    }
    await identities.click()
    if (width < 1024) await expect(sheet).not.toBeVisible()
    else await expect(identities).toHaveAttribute('aria-current', 'page')
    await expect(page).toHaveURL(/\/identities$/)
    await expect(
      page.getByRole('heading', { name: 'Identities', exact: true }),
    ).toBeVisible()
    const tabs = page
      .getByRole('tablist', { name: 'Identity types' })
      .getByRole('tab')
    await expect(tabs).toContainText(['0', '0', '0'])
    expect(
      await tabs.evaluateAll((items) =>
        items
          .filter((item) => item.scrollWidth > item.clientWidth)
          .map((item) => item.textContent),
      ),
    ).toEqual([])
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(width)
  })
  test(`global identity navigation is hidden from non-administrators at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 })
    await layoutFixture(page, 1, false)
    const capabilities = page.waitForResponse('**/api/v1/system/capabilities')
    await page.goto('/')
    await capabilities
    const header = page.getByRole('banner')
    await expect(
      header.getByRole('button', { name: 'Open session menu' }),
    ).toBeVisible()
    await expect(
      header.getByRole('link', { name: 'Identities', exact: true }),
    ).toHaveCount(0)
    await header.getByRole('button', { name: 'Open session menu' }).click()
    await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()
    await expect(
      header.getByRole('link', { name: 'Identities', exact: true }),
    ).toHaveCount(0)
    if (width < 1024) {
      await page.keyboard.press('Escape')
      const trigger = header.getByRole('button', {
        name: 'Open primary navigation',
      })
      await trigger.press('Enter')
      const sheet = page.getByRole('dialog', { name: 'Navigation' })
      await expect(
        sheet.getByRole('link', { name: 'Overview', exact: true }),
      ).toBeVisible()
      const global = sheet.getByRole('navigation', {
        name: 'Global navigation',
        exact: true,
      })
      await expect(
        global.getByRole('button', {
          name: 'Environment Environment 1',
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        sheet.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
      await page.keyboard.press('Escape')
      await expect(trigger).toBeFocused()
    }
  })
}

for (const width of [375, 1440]) {
  test(`global Identities remains available without an environment at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 900 })
    await layoutFixture(page, 0)
    await page.goto('/')
    const header = page.getByRole('banner')
    if (width < 1024)
      await header
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
    const navigation = width < 1024 ? page.getByRole('dialog') : header
    await navigation
      .getByRole('link', { name: 'Identities', exact: true })
      .click()
    await expect(page).toHaveURL(/\/identities$/)
    await expect(
      page.getByRole('heading', { name: 'Identities', exact: true }),
    ).toBeVisible()
  })
}

for (const isSystemAdmin of [true, false]) {
  test(`session menu capabilities stay identical across viewports for ${isSystemAdmin ? 'administrators' : 'members'}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    await layoutFixture(page, 1, isSystemAdmin)
    const email = 'a'.repeat(58) + '@long-subdomain.example.test'
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: { ...session, email } }),
    )
    await page.goto('/')
    const trigger = page.getByRole('button', {
      name: 'Open session menu',
      exact: true,
    })
    await trigger.click()
    const menu = page.locator('[aria-label="Session menu"]')
    for (const width of [1440, 320, 1440]) {
      await page.setViewportSize({ width, height: 900 })
      await expect(trigger).toHaveAttribute('aria-expanded', 'true')
      await expect(menu).toBeVisible()
      await expect
        .poll(async () => {
          const triggerBox = (await trigger.boundingBox())!
          const menuBox = (await menu.boundingBox())!
          return Math.abs(
            menuBox.x + menuBox.width - triggerBox.x - triggerBox.width,
          )
        })
        .toBeLessThanOrEqual(1)
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBe(width)
      const address = menu.getByText(email, { exact: true })
      await expect(address).toBeVisible()
      expect(
        await address.evaluate((node) => node.scrollWidth <= node.clientWidth),
      ).toBe(true)
      await expect(menu.getByRole('button')).toHaveText([
        'Change password',
        'Personal tokens',
        'Sign out',
      ])
      await expect(
        menu.getByRole('link', { name: 'Identities', exact: true }),
      ).toHaveCount(0)
    }
  })
}

for (const viewport of compactViewports) {
  test(`audit keeps results reachable in document flow at ${viewport.width}x${viewport.height}`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    await layoutFixture(page)
    await page.goto(`/environments/${environmentId}/audit`)
    const result = page.getByText('audit-resource-19', { exact: true })
    await expectInDocument(page, result, viewport.width)
  })
}

for (const viewport of [
  { width: 1280, height: 800 },
  { width: 375, height: 812 },
  { width: 768, height: 500 },
  { width: 320, height: 420 },
]) {
  test(`a long environment menu stays within its navigation surface at ${viewport.width}x${viewport.height}`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    await layoutFixture(page, 40)
    await page.goto(`/environments/${environmentId}/audit`)
    if (viewport.width < 1024)
      await page
        .getByRole('button', { name: 'Open primary navigation' })
        .click()
    await page
      .getByRole('button', { name: 'Environment Environment 1', exact: true })
      .click()
    if (viewport.width < 1024) {
      const sheet = page.getByRole('dialog')
      const choices = sheet.getByRole('group', {
        name: 'Environment choices',
        exact: true,
      })
      await expect(choices).toBeVisible()
      await expect(
        page.getByLabel('Environment menu', { exact: true }),
      ).toHaveCount(0)
      await expect(choices.getByRole('button')).toHaveCount(40)
      const lastChoice = choices.getByRole('button', {
        name: 'Environment 40',
        exact: true,
      })
      await lastChoice.scrollIntoViewIfNeeded()
      await expect(lastChoice).toBeInViewport({ ratio: 1 })
      const management = sheet.getByRole('link', {
        name: 'Manage environments',
        exact: true,
      })
      await expect(choices.getByRole('link')).toHaveCount(0)
      await management.scrollIntoViewIfNeeded()
      await expect(management).toBeInViewport({ ratio: 1 })
      await sheet
        .getByRole('button', { name: 'Environment Environment 1', exact: true })
        .click()
      await expect(choices).not.toBeVisible()
      await expect(management).toBeVisible()
      await page.keyboard.press('Escape')
      await expect(sheet).not.toBeVisible()
    } else {
      const panel = page.getByLabel('Environment menu', { exact: true })
      const management = panel.getByRole('link', {
        name: 'Manage environments',
        exact: true,
      })
      await management.scrollIntoViewIfNeeded()
      await expect(management).toBeInViewport({ ratio: 1 })
      const box = (await panel.boundingBox())!
      const triggerBox = (await page
        .getByRole('button', { name: 'Environment Environment 1', exact: true })
        .boundingBox())!
      expect(box.y).toBeGreaterThanOrEqual(43)
      expect(box.y + box.height).toBeLessThanOrEqual(viewport.height)
      expect(box.x).toBeGreaterThanOrEqual(0)
      expect(box.x + box.width).toBeLessThanOrEqual(viewport.width)
      expect(
        Math.abs(box.x + box.width - triggerBox.x - triggerBox.width),
      ).toBeLessThanOrEqual(1)
      await management.focus()
      await page.keyboard.press('Escape')
      await expect(panel).not.toBeVisible()
    }
    expect(await page.evaluate(() => window.scrollY)).toBe(0)
  })
}

for (const isSystemAdmin of [true, false]) {
  test(`sheet environment selection and management work for ${isSystemAdmin ? 'administrators' : 'members'}`, async ({
    page,
  }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    await layoutFixture(page, 2, isSystemAdmin)
    await page.goto(`/environments/${environmentId}/audit`)
    const menu = page.getByRole('button', {
      name: 'Open primary navigation',
      exact: true,
    })
    await menu.click()
    const sheet = page.getByRole('dialog')
    await sheet
      .getByRole('button', { name: 'Environment Environment 1', exact: true })
      .click()
    await sheet
      .getByRole('button', { name: 'Environment 2', exact: true })
      .click()
    await expect(sheet).not.toBeVisible()
    await expect(page).toHaveURL(
      /\/environments\/11111111-1111-4111-8111-000000000001$/,
    )
    await menu.click()
    await expect(
      sheet.getByRole('group', { name: 'Environment choices', exact: true }),
    ).not.toBeVisible()
    await sheet
      .getByRole('link', { name: 'Manage environments', exact: true })
      .click()
    await expect(sheet).not.toBeVisible()
    await expect(page).toHaveURL(/\/environments$/)
  })
}

test('ordinary list tables scroll horizontally inside the results on mobile', async ({
  page,
}) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await mockApplicationReads(page, true)
  await mockEmptyDirectory(page)
  await page.route('**/api/v1/users**', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: '33333333-3333-4333-8333-333333333333',
            display_name: 'Example reviewer',
            email: 'reviewer@example.test',
            status: 'active',
            identity_provider: 'local',
            must_change_password: false,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        ],
        total: 1,
        limit: 20,
        offset: 0,
      },
    }),
  )
  await page.goto('/identities')
  await expect(
    page.getByRole('cell', { name: /Example reviewer/ }),
  ).toBeVisible()
  const headBottom = await page
    .locator('thead')
    .evaluate((head) => head.getBoundingClientRect().bottom)
  const firstRowTop = await page
    .locator('tbody tr')
    .first()
    .evaluate((row) => row.getBoundingClientRect().top)
  expect(firstRowTop).toBeGreaterThanOrEqual(headBottom)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
  const scrollport = await page.getByRole('table').evaluate((table) => {
    let parent = table.parentElement
    while (parent && getComputedStyle(parent).overflowX !== 'auto')
      parent = parent.parentElement
    return parent
      ? { width: parent.clientWidth, contentWidth: parent.scrollWidth }
      : null
  })
  expect(scrollport?.width).toBeLessThanOrEqual(375)
  expect(scrollport!.contentWidth).toBeGreaterThan(scrollport!.width)
  await page
    .getByRole('button', { name: 'Disable', exact: true })
    .scrollIntoViewIfNeeded()
  await expect(
    page.getByRole('button', { name: 'Disable', exact: true }),
  ).toBeInViewport()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    375,
  )
})

for (const { height, title } of [
  {
    height: 500,
    title: 'short desktop keeps results reachable in document flow',
  },
  {
    height: 900,
    title:
      'roomy desktop keeps table headers and page controls fixed while rows scroll',
  },
]) {
  test(title, async ({ page }) => {
    await page.setViewportSize({ width: 1280, height })
    await mockApplicationReads(page)
    const tokens = Array.from({ length: 20 }, (_, index) => ({
      id: randomUUID(),
      user_id: session.user_id,
      name: 'Report ' + (index + 1),
      status: 'active',
      grants: [],
      created_at: '2026-01-01T00:00:00Z',
    }))
    await page.route('**/api/v1/users/me/tokens', (route) =>
      route.fulfill({ json: tokens }),
    )
    await page.goto('/tokens')
    const header = page.getByRole('columnheader', {
      name: 'Token',
      exact: true,
    })
    const search = page.getByRole('searchbox', {
      name: 'Search tokens',
      exact: true,
    })
    const lastRow = page.getByText('Report 20', { exact: true })
    await expectTableScroll(
      page,
      header,
      search,
      lastRow,
      height === 500 ? 'document' : 'rows',
    )
  })
}

test('write charts preview the whole band and shade matches from the legend', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1440, height: 1000 })
  await layoutFixture(page)
  await page.goto(`/environments/${environmentId}`)
  const daily = page.getByRole('application', {
    name: /Daily administrative writes/,
  })
  const succeeded = page.getByRole('button', { name: /^Succeeded/ })
  const failed = page.getByRole('button', { name: /^Failed/ })
  const bars = daily.locator('.recharts-bar-rectangle path')
  await expect(bars).toHaveCount(3)
  await daily.scrollIntoViewIfNeeded()
  const tooltip = page.getByRole('status').filter({ hasText: 'UTC' })
  await daily.focus()
  await expect(tooltip).toContainText('2025-12-12')
  await daily.press('ArrowRight')
  await expect(tooltip).toContainText('2025-12-13')
  await daily.press('ArrowLeft')
  await expect(tooltip).toContainText('2025-12-12')
  const last = (await bars.last().boundingBox())!
  await page.mouse.move(last.x + last.width / 2, last.y - 10)
  await expect(tooltip).toContainText('2025-12-31')
  await expect(tooltip).toContainText('Dec 31')
  const marker = tooltip.locator('[aria-hidden="true"]').first()
  await expect(marker).toHaveCSS('width', '6px')
  await expect(marker).toHaveCSS('height', '6px')
  for (const text of ['3', '75%']) {
    await expect(tooltip.getByText(text, { exact: true })).toHaveCSS(
      'font-family',
      product.monoFont,
    )
  }
  // Counts follow their own labels, so the longer label pushes its count farther right.
  const successes = await tooltip.getByText('3', { exact: true }).boundingBox()
  const failures = await tooltip.getByText('1', { exact: true }).boundingBox()
  expect(successes!.x).toBeGreaterThan(failures!.x)
  await expect(bars.first()).toHaveAttribute('fill-opacity', '0.22')
  await expect(succeeded).not.toContainClass('bg-surface-muted')
  await expect(failed).not.toContainClass('bg-surface-muted')
  await bars.last().hover()
  await expect(failed).not.toContainClass('bg-surface-muted')
  await bars.first().hover()
  await expect(tooltip).toContainText('2025-12-30')
  await expect(tooltip).toContainText(/Failed\s*0\s*0%/)
  await expect(bars.last()).toHaveAttribute('fill-opacity', '0.22')
  await expect(succeeded).not.toContainClass('bg-surface-muted')
  await succeeded.hover()
  await expect(succeeded).toContainClass('bg-surface-muted')
  await expect(daily.locator('.recharts-reference-area-rect')).toHaveCount(2)
  await failed.hover()
  await expect(daily.locator('.recharts-reference-area-rect')).toHaveCount(1)

  const resources = page.getByRole('img', {
    name: /grouped by target resource/,
  })
  const access = resources.locator('[data-category-bar="access"]')
  const environments = resources.locator('[data-category-bar="environment"]')
  const row = (await access.boundingBox())!
  await page.mouse.move(row.x + row.width + 10, row.y + row.height / 2)
  await expect(resources.locator('.recharts-tooltip-wrapper')).toContainText(
    'Access',
  )
  await expect(page.getByRole('button', { name: /^Access 4/ })).toContainClass(
    'bg-surface-muted',
  )
  await expect(environments).toHaveAttribute('fill-opacity', '0.22')
  await access.hover()
  await expect(resources.locator('.recharts-tooltip-wrapper')).toContainText(
    'Writes',
  )
  await expect(environments).toHaveAttribute('fill-opacity', '0.22')
  await page.getByRole('button', { name: /^Environment 16/ }).hover()
  const band = resources.locator('.recharts-reference-area-rect')
  await expect(band).toBeVisible()
  const environment = (await environments.boundingBox())!
  const shade = (await band.boundingBox())!
  // Recharts snaps the inset to a whole pixel even when the band is odd.
  expect(environment.y - shade.y).toBeCloseTo(
    Math.round((shade.height - environment.height) / 2),
    1,
  )
})

for (const { layout, ...viewport } of dashboardViewports) {
  test(`dashboard has one operational summary and bounded layout at ${viewport.width}px`, async ({
    page,
  }) => {
    await page.setViewportSize(viewport)
    await layoutFixture(page)
    await page.goto(`/environments/${environmentId}`)
    await expect(
      page.getByRole('heading', { name: 'Environment 1', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('link', { name: 'View audit', exact: true }),
    ).toHaveCount(1)
    const writes = await sectionLayout(page, 'Administrative writes')
    const resources = await sectionLayout(
      page,
      'Administrative writes by resource',
    )
    expect(writes.style).toEqual(resources.style)
    expect(writes.width).toBeCloseTo(resources.width, 0)
    expect(writes.top === resources.top).toBe(
      layout === 'wide' || layout === 'desktop',
    )

    const truncatedLegends = await page.evaluate(() =>
      Array.from(document.querySelectorAll('button span.truncate'))
        .filter((el) => el.scrollWidth > el.clientWidth + 1)
        .map((el) => el.textContent),
    )
    expect(truncatedLegends).toEqual([])
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBe(viewport.width)
    const rail = page.getByRole('complementary')
    const railLeft = (await rail.boundingBox())!.x
    const activityHeading = rail.getByRole('heading', {
      name: 'Recent activity',
      exact: true,
    })
    expect((await activityHeading.boundingBox())!.x - railLeft).toBe(16)
    if (viewport.width >= 1280) {
      const aside = await page.getByRole('complementary').boundingBox()
      expect(aside!.y).toBe(44)
      expect(aside!.y + aside!.height).toBe(viewport.height)
    }
  })
}

test.describe('shared controls', () => {
  test.beforeEach(async ({ page }) => {
    await mockApplicationReads(page)
    await page.route('**/src/main.tsx', (route) =>
      route.fulfill({
        contentType: 'text/javascript',
        body: "import '/e2e/helpers/controls.tsx'",
      }),
    )
  })
  test('tiles and ring slices track the pointer and keyboard preview', async ({
    page,
  }) => {
    await page.setViewportSize({ width: 1440, height: 1000 })
    await page.goto('/')
    const tiles = page.getByRole('img', { name: 'Tiles' })
    const ring = page.getByRole('img', { name: 'Ring' })
    await expect(ring.locator('.recharts-pie-sector')).toHaveCount(3)
    await expect(ring.locator('svg[tabindex="0"]')).toHaveCount(0)
    await expectTreemapLayout(tiles, 'One', 'Two', 'Three')
    await expectPointerTooltip(
      tiles,
      '[data-treemap-tile="One"] rect',
      'One 60',
    )
    await tiles.locator('[data-treemap-tile="Two"] rect').hover()
    await expect(tiles.locator('.recharts-tooltip-wrapper')).toHaveText(
      'Two 35',
    )
    await expectPointerTooltip(ring, '.recharts-pie', 'One 60')
    await page.getByRole('button', { name: /^Two/ }).focus()
    await expect(tiles.locator('[data-treemap-tile="Two"]')).toHaveText('Two')
    await expect(tiles.locator('[data-treemap-tile="One"]')).toHaveAttribute(
      'opacity',
      '0.35',
    )
  })
  for (const [width, height, scroll] of [
    [375, 667, 'document'],
    [1280, 500, 'document'],
    [1280, 900, 'rows'],
  ] as const) {
    test(`workbench scrolls ${scroll} at ${width}×${height}`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height })
      await page.goto('/')
      const index = page.getByRole('navigation', { name: 'Resources' })
      await expectIndexMetadata(index.getByRole('button', { name: /First/ }), 2)
      await expectIndexMetadata(
        index.getByRole('button', { name: /Second/ }),
        3,
      )
      const search = index.getByRole('searchbox')
      await search.fill('filter')
      await index.getByRole('button', { name: 'Clear', exact: true }).click()
      await expect(search).toHaveValue('')
      await expectTableScroll(
        page,
        page.getByRole('columnheader', { name: 'Name' }),
        search,
        page.getByText('Row 40', { exact: true }),
        scroll,
      )
      if (scroll === 'document') await expectFirstRowBelowHeader(page)
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBe(width)
    })
  }
  test('long notifications fit on mobile and clear on sign-out', async ({
    page,
  }) => {
    await page.clock.install()
    await page.route('**/auth/logout', (route) =>
      route.fulfill({ status: 204 }),
    )
    await page.setViewportSize({ width: 375, height: 812 })
    await page.goto('/')
    await page.getByRole('button', { name: /First/ }).click()
    const toast = page.getByRole('status')
    await expect(toast).toContainText('a'.repeat(200))
    await page.clock.pauseAt(await page.evaluate(() => Date.now() + 100))
    expect(await toast.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(
      true,
    )
    await expect(toast.getByRole('button', { name: 'Close' })).toBeInViewport({
      ratio: 1,
    })
    await page.getByRole('button', { name: 'Open session menu' }).click()
    await page.getByRole('button', { name: 'Sign out', exact: true }).click()
    await expect(page).toHaveURL(/\/session\/ended/)
    await expect(
      page.getByRole('link', { name: 'Sign in again' }),
    ).toBeVisible()
    await expect(toast).toBeEmpty()
  })
})
