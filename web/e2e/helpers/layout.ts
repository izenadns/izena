import type { EnvironmentCensus } from '../../src/lib/api/openapi.gen'
import { inventorySample } from '../../src/lib/product-fixture'
import {
  mockApplicationReads,
  mockEmptyDirectory,
  environmentId,
  environmentList,
} from './application'
import { mockEnvironmentCatalog } from './environment-catalog'
import { expect, type Locator, type Page } from '@playwright/test'

const prefix = `/api/v1/environments/${environmentId}`

export async function layoutFixture(
  page: Page,
  environmentCount = 1,
  isSystemAdmin = true,
  inventory: EnvironmentCensus['inventory'] = inventorySample,
) {
  await mockApplicationReads(page, isSystemAdmin)
  await mockEmptyDirectory(page)
  if (environmentCount === 0) return
  await mockEnvironmentCatalog(page, environmentList(environmentCount))
  await page.route(`**${prefix}/**`, (route) => {
    const url = new URL(route.request().url()),
      path = decodeURIComponent(url.pathname)
    if (path === `${prefix}/census`)
      return route.fulfill({
        json: {
          inventory,
          audit_activity: Array.from({ length: 20 }, (_, index) => ({
            day: `2025-12-${String(index + 12).padStart(2, '0')}`,
            succeeded: index === 18 ? 16 : index === 19 ? 3 : 0,
            failed: index === 19 ? 1 : 0,
            started: 0,
            total: index === 18 ? 16 : index === 19 ? 4 : 0,
          })),
          audit_by_resource: [
            { key: 'environment', count: 16 },
            { key: 'access', count: 4 },
          ],
        },
      })
    if (path.includes('/audit-events'))
      return route.fulfill({
        json: {
          items: Array.from({ length: 20 }, (_, index) => ({
            id: `event-${index}`,
            environment_id: environmentId,
            actor_kind: 'user',
            actor_id: environmentId,
            actor_name: 'Reviewer',
            action: 'environment.update',
            resource_type: 'environment',
            resource_id: `audit-resource-${index}`,
            status: 'succeeded',
            created_at: '2026-01-01T00:00:00Z',
            details: {},
          })).slice(0, Number(url.searchParams.get('limit') ?? 20)),
          next_cursor: null,
        },
      })
    return route.fallback()
  })
}

export async function expectTableScroll(
  page: Page,
  header: Locator,
  search: Locator,
  lastRow: Locator,
  scroll: 'document' | 'rows',
) {
  await expect(header).toBeVisible()
  await expect(search).toBeVisible()
  await expect(lastRow).toBeVisible()
  await expect(lastRow).not.toBeInViewport()
  const beforeHeader = (await header.boundingBox())!
  const beforeSearch = (await search.boundingBox())!
  await lastRow.scrollIntoViewIfNeeded()
  await expect(lastRow).toBeInViewport({ ratio: 0.9 })
  if (scroll === 'document') {
    await expect(page.getByRole('main')).toHaveCount(1)
    expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0)
    return
  }
  const afterHeader = (await header.boundingBox())!
  const afterSearch = (await search.boundingBox())!
  expect(afterHeader.y).toBe(beforeHeader.y)
  expect(afterSearch.y).toBe(beforeSearch.y)
  expect(await page.evaluate(() => window.scrollY)).toBe(0)
}

export async function expectFirstRowBelowHeader(page: Page) {
  const head = (await page.locator('thead').boundingBox())!
  const row = (await page.locator('tbody tr').first().boundingBox())!
  expect(row.y).toBeGreaterThanOrEqual(head.y + head.height)
}

export async function expectIndexMetadata(row: Locator, count: number) {
  const marker = row.getByRole('img').first()
  await expect(marker).toHaveCSS('width', '8px')
  await expect(marker).toHaveCSS('height', '8px')
  const metadata = row.locator('[data-slot="resource-index-metadata"]').first()
  const items = metadata.locator(':scope > span')
  await expect(items).toHaveCount(count)
  await expect(items.first()).toHaveCSS('text-align', 'left')
  await expect(items.last()).toHaveCSS('text-align', 'right')
  const line = (await metadata.boundingBox())!
  const right = (await items.last().boundingBox())!
  expect((await items.first().boundingBox())!.x).toBeCloseTo(line.x)
  expect(right.x + right.width).toBeCloseTo(line.x + line.width)
  if (count === 3) {
    const center = (await items.nth(1).boundingBox())!
    expect(center.x + center.width / 2).toBeCloseTo(line.x + line.width / 2, 0)
  }
}

export async function expectTreemapLayout(
  chart: Locator,
  large: string,
  medium: string,
  small: string,
) {
  const bounds = (await chart.boundingBox())!
  const tiles = await chart.locator('[data-treemap-tile] rect').all()
  expect(tiles.length).toBeGreaterThanOrEqual(3)
  for (const tile of tiles) {
    const box = (await tile.boundingBox())!
    expect(box.x).toBeGreaterThanOrEqual(bounds.x - 0.5)
    expect(box.y).toBeGreaterThanOrEqual(bounds.y - 0.5)
    expect(box.x + box.width).toBeLessThanOrEqual(bounds.x + bounds.width + 0.5)
    expect(box.y + box.height).toBeLessThanOrEqual(
      bounds.y + bounds.height + 0.5,
    )
  }
  const area = async (label: string) => {
    const box = (await chart
      .locator(`[data-treemap-tile="${label}"] rect`)
      .boundingBox())!
    return box.width * box.height
  }
  const middle = await area(medium)
  expect(await area(large)).toBeGreaterThan(middle)
  expect(middle).toBeGreaterThan(await area(small))
}

export async function expectPointerTooltip(
  chart: Locator,
  shape: string,
  label: string,
) {
  const target = chart.locator(shape).first()
  await target.scrollIntoViewIfNeeded()
  const box = (await target.boundingBox())!
  const x = box.x + box.width / 2 + 4
  const mouse = chart.page().mouse
  await mouse.move(x, box.y + 8)
  const tooltip = chart.locator('.recharts-tooltip-wrapper')
  await expect(tooltip).toBeVisible()
  await expect(tooltip).toContainText(label)
  const before = (await tooltip.boundingBox())!
  await mouse.move(x + 12, box.y + 11)
  await expect
    .poll(async () => (await tooltip.boundingBox())?.x)
    .toBeCloseTo(before.x + 12, 0)
  expect((await tooltip.boundingBox())!.y).toBeCloseTo(before.y + 3, 0)
}

export const compactViewports = [
  { width: 375, height: 667 },
  { width: 1280, height: 500 },
]
export const dashboardViewports = [
  { width: 1920, height: 1080, layout: 'wide' },
  { width: 1280, height: 900, layout: 'desktop' },
  { width: 1024, height: 900, layout: 'desktop' },
  { width: 768, height: 900, layout: 'tablet' },
  { width: 320, height: 667, layout: 'phone' },
]
export const sectionLayout = (page: Page, name: string) =>
  page.getByRole('heading', { name, exact: true }).evaluate((heading) => {
    const section = heading.closest('section')!
    const bounds = heading.getBoundingClientRect()
    const plot = section
      .querySelector('[role="img"], [role="application"]')!
      .getBoundingClientRect()
    const { left, width } = section.getBoundingClientRect()
    return {
      top: bounds.top,
      width,
      style: {
        height: bounds.height,
        fontSize: getComputedStyle(heading).fontSize,
        titleInset: bounds.left - left,
        plotInset: plot.left - left,
      },
    }
  })

export async function expectInDocument(
  page: Page,
  result: Locator,
  width: number,
) {
  await result.scrollIntoViewIfNeeded()
  await expect(result).toBeInViewport({ ratio: 0.9 })
  await expect(page.getByRole('main')).toHaveCount(1)
  expect(await page.evaluate(() => window.scrollY)).toBeGreaterThan(0)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(
    width,
  )
}
