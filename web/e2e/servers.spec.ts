import { expect, test } from '@playwright/test'
import {
  environmentId,
  mockApplicationReads,
  mockPowerDNSReads,
  problem,
  session,
} from './helpers/application'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test.use({ trace: 'off', screenshot: 'off', video: 'off' })
test.beforeEach(async ({ page }) => mockApplicationReads(page))

test.describe('PowerDNS server administration', () => {
  test.beforeEach(async ({ page }) => mockPowerDNSReads(page))
  for (const action of ['Test connection', 'Check all']) {
    test(`disables both connection checks while ${action} is pending`, async ({
      page,
    }) => {
      await mockEnvironmentCatalog(page, [
        { id: environmentId, name: 'Alpha', role: 'owner' },
      ])
      await page.route('**/api/v1/session', (route) =>
        route.fulfill({ json: session }),
      )
      let requests = 0
      let release!: () => void
      const pending = new Promise<void>((resolve) => {
        release = resolve
      })
      await page.route('**/servers/*/test', async (route) => {
        requests++
        await pending
        await route.fulfill({ json: { status: 'passed', code: 'ok' } })
      })

      try {
        await page.goto(`/environments/${environmentId}/servers`)
        await page.getByRole('button', { name: action, exact: true }).click()
        await expect.poll(() => requests).toBe(1)
        await expect(
          page.getByRole('button', { name: 'Testing…', exact: true }),
        ).toBeDisabled()
        await expect(
          page.getByRole('button', {
            name: action === 'Check all' ? 'Checking…' : 'Check all',
            exact: true,
          }),
        ).toBeDisabled()
      } finally {
        release()
      }
      await expect(
        page.getByRole('button', { name: 'Test connection', exact: true }),
      ).toBeEnabled()
      await expect(
        page.getByRole('button', { name: 'Check all', exact: true }),
      ).toBeEnabled()
      expect(requests).toBe(1)
    })
  }

  for (const middleProbeFails of [false, true]) {
    test(`Check all refreshes the inventory once after ${middleProbeFails ? 'a failed middle probe' : 'all probes'}`, async ({
      page,
    }) => {
      const servers = Array.from({ length: 101 }, (_, index) => ({
        id: `22222222-2222-4222-8222-${String(index).padStart(12, '0')}`,
        environment_id: environmentId,
        name: `DNS ${index + 1}`,
        role: index < 3 ? 'owner' : 'viewer',
        provider: 'powerdns-authoritative',
        provider_name: 'PowerDNS Authoritative',
        settings: {
          base_url: 'https://dns.example.test',
          server_id: 'localhost',
        },
        credential_configured: true,
        configured_fields: ['base_url', 'server_id', 'api_key'],
        last_test_status: 'passed',
      }))
      const activeServer = servers[middleProbeFails ? 1 : 0]!
      const zones = Array.from({ length: 5 }, (_, index) => ({
        id: `zone-${index}.test.`,
        name: `zone-${index}.test.`,
        kind: 'native',
        role: 'owner',
        dnssec: false,
        serial: 1,
        rrsets: [],
      }))
      const probes: string[] = []
      const detailReads: string[] = []
      const inventoryReads: number[] = []
      let releaseFinalProbe!: () => void
      const finalProbe = new Promise<void>((resolve) => {
        releaseFinalProbe = resolve
      })
      let releaseInventoryRefresh!: () => void
      const inventoryRefresh = new Promise<void>((resolve) => {
        releaseInventoryRefresh = resolve
      })
      await mockEnvironmentCatalog(page, [
        { id: environmentId, name: 'Alpha', role: 'owner' },
      ])
      await page.route('**/api/v1/session', (route) =>
        route.fulfill({ json: session }),
      )
      await page.route(
        `**/api/v1/environments/${environmentId}/servers?*`,
        async (route) => {
          const offset = Number(
            new URL(route.request().url()).searchParams.get('offset') ?? '0',
          )
          inventoryReads.push(offset)
          if (probes.length === 3 && offset === 0) await inventoryRefresh
          return route.fulfill({
            json: {
              items: servers.slice(offset, offset + 100),
              total: servers.length,
            },
          })
        },
      )
      await page.route(
        `**/api/v1/environments/${environmentId}/servers/*/test`,
        async (route) => {
          probes.push(new URL(route.request().url()).pathname)
          if (probes.length === 3) await finalProbe
          if (middleProbeFails && probes.length === 2)
            return route.fulfill({
              status: 503,
              json: {
                ...problem(503),
                code: 'dependency_unavailable',
                detail: 'The connection check could not be completed.',
              },
            })
          return route.fulfill({ json: { status: 'passed' } })
        },
      )
      await page.route(
        `**/api/v1/environments/${environmentId}/servers/*/zones`,
        (route) => route.fulfill({ json: { items: zones } }),
      )
      await page.route(
        `**/api/v1/environments/${environmentId}/servers/*/zones/*`,
        (route) => {
          const path = new URL(route.request().url()).pathname
          detailReads.push(path)
          return route.fulfill({
            json: zones.find((zone) => path.endsWith(`/zones/${zone.id}`)),
          })
        },
      )
      await page.goto(
        `/environments/${environmentId}/servers?server=${activeServer.id}`,
      )
      await expect(
        page.getByRole('cell', { name: '0', exact: true }),
      ).toHaveCount(10)
      detailReads.length = 0
      inventoryReads.length = 0

      await page.getByRole('button', { name: 'Check all', exact: true }).click()
      try {
        await expect.poll(() => probes.length).toBe(3)
        await expect(
          page.getByRole('button', { name: 'Checking…', exact: true }),
        ).toBeDisabled()
        await expect(
          page.getByRole('button', { name: 'Testing…', exact: true }),
        ).toBeDisabled()
        expect(inventoryReads).toEqual([])
        releaseFinalProbe()
        await expect.poll(() => inventoryReads).toEqual([0])
        await expect(
          page.getByRole('button', { name: 'Checking…', exact: true }),
        ).toBeDisabled()
        await expect(
          page.getByRole('button', { name: 'Testing…', exact: true }),
        ).toBeDisabled()
        await expect(page.getByText('Connection checks complete')).toHaveCount(
          0,
        )
      } finally {
        releaseFinalProbe()
        releaseInventoryRefresh()
      }
      await expect(
        page.getByRole('button', { name: 'Check all', exact: true }),
      ).toBeEnabled()
      expect(probes).toEqual(
        servers
          .slice(0, 3)
          .map(
            (server) =>
              `/api/v1/environments/${environmentId}/servers/${server.id}/test`,
          ),
      )
      expect(detailReads).toHaveLength(zones.length)
      expect(
        detailReads.every((path) =>
          path.includes(`/servers/${activeServer.id}/`),
        ),
      ).toBe(true)
      expect(inventoryReads).toEqual([0, 100])
      if (middleProbeFails) {
        await expect(
          page.getByRole('heading', { name: 'Connection test failed' }),
        ).toBeVisible()
        await expect(
          page.getByText('The connection check could not be completed.'),
        ).toBeVisible()
        await page.getByRole('button', { name: 'Test connection' }).click()
        await expect(page.getByText('Connection passed')).toBeVisible()
        await expect(
          page.getByRole('heading', { name: 'Connection test failed' }),
        ).toHaveCount(0)
      }
    })
  }

  test('does not substitute another connection for an unavailable server selection', async ({
    page,
  }) => {
    const missingId = '88888888-8888-4888-8888-888888888888'
    await mockEnvironmentCatalog(page, [
      { id: environmentId, name: 'Alpha', role: 'owner' },
    ])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: session }),
    )
    await page.goto(
      `/environments/${environmentId}/servers?server=${missingId}`,
    )
    await expect(
      page.getByRole('heading', { name: 'Server is not available' }),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Remove server', exact: true }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Configure', exact: true }),
    ).toHaveCount(0)
    expect(new URL(page.url()).searchParams.get('server')).toBe(missingId)

    await page.getByRole('button', { name: 'Choose a server' }).click()
    await expect(
      page.getByRole('heading', { name: 'Primary DNS', exact: true }),
    ).toBeVisible()
    expect(new URL(page.url()).searchParams.has('server')).toBe(false)
    await expect(
      page.getByRole('button', { name: 'Remove server', exact: true }),
    ).toBeVisible()
  })

  for (const timing of ['before confirmation', 'while pending'] as const) {
    test(`keeps server removal bound across navigation ${timing}`, async ({
      page,
    }) => {
      const serverId = '77777777-7777-4777-8777-777777777777'
      const otherId = '88888888-8888-4888-8888-888888888888'
      const servers = [serverId, otherId].map((id, index) => ({
        role: 'owner',
        id,
        environment_id: environmentId,
        name: index ? 'Other DNS' : 'Primary DNS',
        provider: 'powerdns-authoritative',
        provider_name: 'PowerDNS Authoritative',
        settings: {
          base_url: 'https://dns.example.test',
          server_id: 'localhost',
        },
        credential_configured: true,
        configured_fields: ['base_url', 'server_id', 'api_key'],
        last_test_status: 'failed',
        last_test_code: 'unavailable',
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      }))
      let deleted = false
      let requested = false
      let release!: () => void
      const pending = new Promise<void>((resolve) => {
        release = resolve
      })
      await mockEnvironmentCatalog(page, [
        { id: environmentId, name: 'Alpha', role: 'owner' },
      ])
      await page.route('**/api/v1/session', (route) =>
        route.fulfill({
          json: {
            ...session,
          },
        }),
      )
      await page.route(
        `**/api/v1/environments/${environmentId}/servers?*`,
        (route) =>
          route.fulfill({
            json: {
              items: deleted ? [servers[1]] : servers,
              total: deleted ? 1 : 2,
              limit: 100,
              offset: 0,
            },
          }),
      )
      await page.route(
        `**/api/v1/environments/${environmentId}/servers/${serverId}`,
        async (route) => {
          expect(route.request().method()).toBe('DELETE')
          requested = true
          await pending
          deleted = true
          await route.fulfill({ status: 204 })
        },
      )
      await page.goto(
        `/environments/${environmentId}/servers?server=${serverId}`,
      )
      await page
        .getByRole('button', { name: 'Remove server', exact: true })
        .click()
      const navigateToOther = async () => {
        await page.evaluate((nextId) => {
          const next = new URL(window.location.href)
          next.searchParams.set('server', nextId)
          window.history.pushState(window.history.state, '', next)
          window.dispatchEvent(
            new PopStateEvent('popstate', { state: window.history.state }),
          )
        }, otherId)
        await expect(
          page.getByRole('heading', {
            name: 'Other DNS',
            exact: true,
            includeHidden: true,
          }),
        ).toBeVisible()
      }
      if (timing === 'before confirmation') await navigateToOther()
      await expect(page.getByRole('dialog')).toContainText('Primary DNS')
      await expect(page.getByRole('dialog')).toContainText('Alpha')
      await page
        .getByRole('dialog')
        .getByRole('button', { name: 'Remove server', exact: true })
        .click()
      await expect.poll(() => requested).toBe(true)
      if (timing === 'while pending') await navigateToOther()
      release()
      await expect(page.getByRole('dialog')).toHaveCount(0)
      await expect
        .poll(() => new URL(page.url()).searchParams.get('server'))
        .toBe(otherId)
      await expect(
        page.getByRole('heading', { name: 'Other DNS', exact: true }),
      ).toBeVisible()
    })
  }
  test('creates, tests, rotates, and removes a server without redisplaying its key', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let serverExists = false
    let deleteObserved = false
    let rotationBody: Record<string, unknown> | null = null
    const server = {
      role: 'owner',
      id: serverId,
      environment_id: environmentId,
      name: 'Primary DNS',
      provider: 'powerdns-authoritative',
      provider_name: 'PowerDNS Authoritative',
      settings: {
        base_url: 'https://dns.example.test',
        server_id: 'localhost',
      },
      credential_configured: true,
      configured_fields: ['base_url', 'server_id', 'api_key'],
      discovered_daemon_type: null,
      discovered_version: null,
      last_test_status: null,
      last_test_code: null,
      last_tested_at: null,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: { ...session, csrf_token: 'csrf' },
      }),
    )
    await page.route(
      (url) =>
        new URL(url).pathname ===
        `/api/v1/environments/${environmentId}/servers`,
      async (route) => {
        if (route.request().method() === 'GET')
          return route.fulfill({
            json: {
              items: serverExists ? [server] : [],
              total: serverExists ? 1 : 0,
              limit: 50,
              offset: 0,
            },
          })
        const body = route.request().postDataJSON() as Record<string, unknown>
        expect(body).toEqual({
          name: 'Primary DNS',
          connection: {
            provider: 'powerdns-authoritative',
            settings: {
              base_url: 'https://dns.example.test',
              server_id: 'localhost',
            },
            secrets: { api_key: 'server-secret' },
          },
        })
        serverExists = true
        return route.fulfill({ status: 201, json: server })
      },
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      async (route) => {
        if (route.request().method() === 'GET')
          return route.fulfill({ json: server })
        if (route.request().method() === 'PATCH') {
          rotationBody = route.request().postDataJSON() as Record<
            string,
            unknown
          >
          return route.fulfill({ json: server })
        }
        deleteObserved = true
        serverExists = false
        return route.fulfill({ status: 204 })
      },
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/test`,
      (route) =>
        route.fulfill({
          json: {
            status: 'passed',
            code: 'ok',
            detail: 'PowerDNS answered.',
            daemon_type: 'authoritative',
            version: '4.9.0',
          },
        }),
    )

    await page.goto(`/environments/${environmentId}/servers`)
    await page.getByRole('button', { name: 'Configure server' }).click()
    const setup = page.getByRole('dialog', { name: 'Add connection' })
    await expect(
      setup.getByRole('textbox', { name: 'API base URL' }),
    ).toHaveCount(0)
    await expect(setup.locator('input[type="password"]')).toHaveCount(0)
    await setup.getByRole('combobox', { name: 'Provider' }).click()
    await page.getByRole('option', { name: 'PowerDNS Authoritative' }).click()
    await page
      .getByRole('textbox', { name: 'Friendly name' })
      .fill('Primary DNS')
    await page
      .getByRole('textbox', { name: 'API base URL' })
      .fill('https://dns.example.test')
    await page.getByRole('textbox', { name: 'Server id' }).fill('localhost')
    await page.getByLabel('API key').fill('server-secret')
    await page.getByRole('button', { name: 'Add connection' }).last().click()
    await expect(
      page
        .getByRole('navigation', { name: 'Configured servers' })
        .getByRole('button', { name: /Primary DNS/ }),
    ).toHaveText(/^Primary DNS\nNot tested\nPowerDNS Authoritative$/i, {
      useInnerText: true,
    })
    await expect(page.locator('input[type="password"]')).toHaveCount(0)

    await page.getByRole('button', { name: /Primary DNS/ }).click()
    await page.getByRole('button', { name: 'Test connection' }).click()
    await expect(page.getByText('Connection passed')).toBeVisible()
    await page
      .getByRole('status')
      .getByRole('button', { name: 'Close' })
      .click()
    await expect(page.getByText('Connection passed')).toHaveCount(0)
    await expect(
      page.getByRole('heading', { name: 'Credential', exact: true }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Replace credential', exact: true }),
    ).toHaveCount(0)
    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    await page.getByLabel('Replace API key (optional)').fill('rotated-secret')
    await page.getByRole('button', { name: 'Save connection' }).click()
    await expect
      .poll(() => rotationBody)
      .toEqual({
        connection: {
          provider: 'powerdns-authoritative',
          secrets: { api_key: 'rotated-secret' },
        },
      })
    await expect(page.locator('input[type="password"]')).toHaveCount(0)
    await page.getByRole('button', { name: 'Remove server' }).click()
    await expect(page.getByText(/zones are untouched/i)).toBeVisible()
    await page
      .getByRole('dialog')
      .getByRole('button', { name: 'Remove server' })
      .click()
    await expect.poll(() => deleteObserved).toBe(true)
    await expect
      .poll(() => new URL(page.url()).searchParams.has('server'))
      .toBe(false)
  })

  test('does not surface server metadata outside the environment scope', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'viewer',
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: { ...session },
      }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      (route) =>
        route.fulfill({
          status: 403,
          contentType: 'application/problem+json',
          json: {
            ...problem(403),
            detail: 'The server is not visible to this environment.',
            code: 'forbidden',
          },
        }),
    )

    await page.route(
      `**/api/v1/environments/${environmentId}/servers?*`,
      (route) =>
        route.fulfill({
          status: 403,
          json: { ...problem(403), code: 'forbidden' },
        }),
    )
    await page.goto(
      `/environments/${environmentId}/servers?server=${encodeURIComponent(serverId)}`,
    )
    await expect(
      page.getByText('Server administration is restricted'),
    ).toBeVisible()
    await expect(
      page.getByText('The server is not visible to this environment.'),
    ).toHaveCount(0)
    await expect(page.getByText('Primary DNS')).toHaveCount(0)
  })

  test('loads and searches every server page in the sidebar', async ({
    page,
  }) => {
    const servers = Array.from({ length: 101 }, (_, index) => ({
      role: 'owner',
      id: `77777777-7777-4777-8777-${String(index).padStart(12, '0')}`,
      environment_id: environmentId,
      name: `Server ${String(index).padStart(3, '0')}`,
      provider: 'powerdns-authoritative',
      provider_name: 'PowerDNS Authoritative',
      settings: {
        base_url: 'https://dns.example.test',
        server_id: 'localhost',
      },
      credential_configured: true,
      configured_fields: ['base_url', 'server_id', 'api_key'],
      last_test_status: 'failed',
      last_test_code: 'unavailable',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }))
    await mockEnvironmentCatalog(page, [
      { id: environmentId, name: 'Alpha', role: 'owner' },
    ])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: {
          ...session,
        },
      }),
    )
    const offsets: number[] = []
    await page.route(
      `**/api/v1/environments/${environmentId}/servers?*`,
      (route) => {
        const offset = Number(
          new URL(route.request().url()).searchParams.get('offset') ?? '0',
        )
        offsets.push(offset)
        return route.fulfill({
          json: {
            items: servers.slice(offset, offset + 100),
            total: servers.length,
            limit: 100,
            offset,
          },
        })
      },
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/*/audit-events?*`,
      (route) => route.fulfill({ json: { items: [], next_cursor: null } }),
    )
    await page.goto(
      `/environments/${environmentId}/servers?server=${servers[100]!.id}`,
    )
    await expect(
      page.getByRole('heading', { name: 'Server 100', exact: true }),
    ).toBeVisible()
    expect(offsets).toContain(100)
    await page
      .getByRole('navigation', { name: 'Configured servers' })
      .getByRole('searchbox', { name: 'Search', exact: true })
      .fill('Server 100')
    await expect(page.getByRole('button', { name: /Server 100/ })).toBeVisible()
    await expect(page.getByRole('button', { name: /Server 000/ })).toHaveCount(
      0,
    )
    await expect(
      page
        .getByRole('navigation', { name: 'Configured servers' })
        .getByRole('button', { name: 'Next', exact: true }),
    ).toHaveCount(0)
  })

  test('sends only changed fields when editing server metadata', async ({
    page,
  }) => {
    await page.clock.setFixedTime(new Date('2026-01-01T00:04:00Z'))
    const serverId = '77777777-7777-4777-8777-777777777777'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let updateBody: Record<string, unknown> | null = null
    let server = {
      role: 'owner',
      id: serverId,
      environment_id: environmentId,
      name: 'Primary DNS',
      provider: 'powerdns-authoritative',
      provider_name: 'PowerDNS Authoritative',
      settings: {
        base_url: 'https://dns.example.test',
        server_id: 'localhost',
      },
      credential_configured: true,
      configured_fields: ['base_url', 'server_id', 'api_key'],
      discovered_daemon_type: 'authoritative',
      discovered_version: '4.9.0',
      last_test_status: 'passed',
      last_test_code: 'ok',
      last_tested_at: '2026-01-01T00:00:00Z',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: { ...session, csrf_token: 'csrf' },
      }),
    )
    await page.route(
      (url) =>
        new URL(url).pathname ===
        `/api/v1/environments/${environmentId}/servers`,
      (route) =>
        route.fulfill({
          json: { items: [server], total: 1, limit: 50, offset: 0 },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      async (route) => {
        if (route.request().method() === 'PATCH') {
          updateBody = route.request().postDataJSON() as Record<string, unknown>
          const { name } = updateBody
          server = {
            ...server,
            name: typeof name === 'string' ? name : server.name,
            updated_at: '2026-01-02T00:00:00Z',
          }
        }
        return route.fulfill({ json: server })
      },
    )

    await page.goto(`/environments/${environmentId}/servers`)
    await page.getByRole('button', { name: /Primary DNS/ }).click()
    await expect(
      page.getByRole('heading', { name: 'Primary DNS' }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    await page
      .getByRole('textbox', { name: 'Friendly name' })
      .fill('Renamed DNS')
    await page.getByRole('button', { name: 'Save connection' }).click()

    await expect.poll(() => updateBody).toEqual({ name: 'Renamed DNS' })
    await expect(
      page.getByRole('heading', { name: 'Renamed DNS' }),
    ).toBeVisible()
    const indexRow = page
      .getByRole('navigation', { name: 'Configured servers' })
      .getByRole('button', { name: /Renamed DNS/ })
    await expect(indexRow).toHaveText(
      /^Renamed DNS\nReachable\s+Checked 4 min\. ago\nPowerDNS Authoritative 4\.9\.0$/i,
      { useInnerText: true },
    )
    await expect(
      page.getByRole('complementary').getByText('Last check', { exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('complementary').getByText('Version', { exact: true }),
    ).toBeVisible()
    await expect(page.getByText('4.9.0').first()).toBeVisible()

    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    const editor = page.getByRole('dialog', { name: 'Configure connection' })
    await expect(editor.getByLabel('API base URL')).toHaveCount(0)
    await expect(editor.getByLabel('Server id')).toHaveCount(0)
    await editor
      .getByLabel('Replace API key (optional)')
      .fill('example-replacement-key')
    await editor.getByRole('button', { name: 'Save connection' }).click()

    await expect
      .poll(() => updateBody)
      .toEqual({
        connection: {
          provider: 'powerdns-authoritative',
          secrets: { api_key: 'example-replacement-key' },
        },
      })
  })

  test('clears a configured CA bundle when switching back to system trust', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let updateBody: Record<string, unknown> | null = null
    let release = () => {}
    const response = new Promise<void>((resolve) => {
      release = resolve
    })
    let server = {
      role: 'owner',
      id: serverId,
      environment_id: environmentId,
      name: 'Private CA DNS',
      provider: 'powerdns-authoritative',
      provider_name: 'PowerDNS Authoritative',
      settings: {
        base_url: 'https://dns.example.test',
        server_id: 'localhost',
      },
      credential_configured: true,
      configured_fields: ['base_url', 'server_id', 'api_key', 'ca_bundle_pem'],
      discovered_daemon_type: null,
      discovered_version: null,
      last_test_status: null,
      last_test_code: null,
      last_tested_at: null,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({
        json: { ...session, csrf_token: 'csrf' },
      }),
    )
    await page.route(
      (url) =>
        new URL(url).pathname ===
        `/api/v1/environments/${environmentId}/servers`,
      (route) =>
        route.fulfill({
          json: { items: [server], total: 1, limit: 50, offset: 0 },
        }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      async (route) => {
        if (route.request().method() === 'PATCH') {
          updateBody = route.request().postDataJSON() as Record<string, unknown>
          await response
          server = {
            ...server,
            ...updateBody,
            configured_fields: server.configured_fields.filter(
              (field) => field !== 'ca_bundle_pem',
            ),
            updated_at: '2026-01-02T00:00:00Z',
          }
        }
        return route.fulfill({ json: server })
      },
    )

    await page.goto(`/environments/${environmentId}/servers`)
    await page.getByRole('button', { name: /Private CA DNS/ }).click()
    await expect(
      page.getByRole('heading', { name: 'Private CA DNS' }),
    ).toBeVisible()
    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    await page.getByRole('checkbox', { name: /Use system trust/ }).check()
    await page.getByRole('button', { name: 'Save connection' }).click()

    try {
      await expect
        .poll(() => updateBody)
        .toEqual({
          connection: {
            provider: 'powerdns-authoritative',
            settings: { ca_bundle_pem: '' },
          },
        })
      const sheet = page.getByRole('dialog', { name: 'Configure connection' })
      await expect(
        sheet.getByRole('checkbox', { name: /Use system trust/ }),
      ).toBeDisabled()
      await expect(
        sheet.getByRole('textbox', { name: 'Friendly name' }),
      ).toBeDisabled()
    } finally {
      release()
    }
    await expect(page.getByRole('dialog')).not.toBeVisible()
  })

  test('hides server management actions from viewers', async ({ page }) => {
    await mockPowerDNSReads(page, 'viewer')
    const serverId = '77777777-7777-4777-8777-777777777777'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'viewer',
    }
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: { ...session } }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      (route) =>
        route.fulfill({
          json: {
            role: 'viewer',
            id: serverId,
            environment_id: environmentId,
            name: 'Primary DNS',
            provider: 'powerdns-authoritative',
            provider_name: 'PowerDNS Authoritative',
            settings: {
              base_url: 'https://dns.example.test',
              server_id: 'localhost',
            },
            credential_configured: true,
            configured_fields: ['base_url', 'server_id', 'api_key'],
            discovered_daemon_type: null,
            discovered_version: null,
            last_test_status: null,
            last_test_code: null,
            last_tested_at: null,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        }),
    )

    await page.goto(
      `/environments/${environmentId}/servers?server=${encodeURIComponent(serverId)}`,
    )
    await expect(
      page.getByRole('heading', { name: 'Primary DNS', exact: true }),
    ).toBeVisible()
    await expect(
      page.getByRole('button', { name: 'Test connection' }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Configure', exact: true }),
    ).toHaveCount(0)
    await expect(
      page.getByRole('button', { name: 'Remove server' }),
    ).toHaveCount(0)
  })

  test('keeps zones and server removal confirmation after a failed request', async ({
    page,
  }) => {
    const serverId = '77777777-7777-4777-8777-777777777777'
    const environment = {
      id: environmentId,
      name: 'Alpha',
      role: 'owner',
    }
    let removalAttempted = false
    let refreshRequested = false
    let releaseRefresh!: () => void
    const refreshPending = new Promise<void>((resolve) => {
      releaseRefresh = resolve
    })
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}/zones`,
      async (route) => {
        if (removalAttempted) {
          refreshRequested = true
          await refreshPending
        }
        return route.fallback()
      },
    )
    await mockEnvironmentCatalog(page, [environment])
    await page.route('**/api/v1/session', (route) =>
      route.fulfill({ json: { ...session } }),
    )
    await page.route(
      `**/api/v1/environments/${environmentId}/servers/${serverId}`,
      (route) => {
        if (route.request().method() === 'DELETE') {
          removalAttempted = true
          return route.fulfill({
            status: 503,
            contentType: 'application/problem+json',
            body: JSON.stringify({
              ...problem(503),
              detail: 'Server service unavailable.',
              code: 'dependency_unavailable',
            }),
          })
        }
        return route.fulfill({
          json: {
            role: 'owner',
            id: serverId,
            environment_id: environmentId,
            name: 'Primary DNS',
            provider: 'powerdns-authoritative',
            provider_name: 'PowerDNS Authoritative',
            settings: {
              base_url: 'https://dns.example.test',
              server_id: 'localhost',
            },
            credential_configured: true,
            configured_fields: ['base_url', 'server_id', 'api_key'],
            discovered_daemon_type: null,
            discovered_version: null,
            last_test_status: null,
            last_test_code: null,
            last_tested_at: null,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          },
        })
      },
    )

    await page.goto(
      `/environments/${environmentId}/servers?server=${encodeURIComponent(serverId)}`,
    )
    const zone = page.getByRole('cell', {
      name: 'example.test.',
      exact: true,
      includeHidden: true,
    })
    await expect(zone).toBeVisible()
    await page.getByRole('button', { name: 'Remove server' }).click()
    await page
      .getByRole('dialog')
      .getByRole('button', { name: 'Remove server' })
      .click()
    try {
      await expect.poll(() => refreshRequested).toBe(true)
      await expect(zone).toBeVisible()
    } finally {
      releaseRefresh()
    }
    await expect(
      page.getByRole('heading', { name: 'Remove server?' }),
    ).toBeVisible()
    await expect(page.getByText('Server service unavailable.')).toBeVisible()
  })
})

test('replaces a pending zone catalog after rotating an API key', async ({
  page,
}) => {
  function deferred() {
    let resolve!: () => void
    const promise = new Promise<void>((done) => {
      resolve = done
    })
    return { promise, resolve }
  }
  await mockPowerDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  const serverId = '77777777-7777-4777-8777-777777777777'
  const prefix = `/api/v1/environments/${environmentId}/servers`
  const openingURL = 'https://dns.example.test'
  let server = {
    role: 'owner',
    id: serverId,
    environment_id: environmentId,
    name: 'Primary DNS',
    provider: 'powerdns-authoritative',
    provider_name: 'PowerDNS Authoritative',
    settings: { base_url: openingURL, server_id: 'localhost' },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key'],
    last_test_status: 'passed',
    last_test_code: 'ok',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  const oldZone = {
    role: 'owner',
    id: 'old-catalog.test.',
    name: 'old-catalog.test.',
    kind: 'native',
    serial: 12,
    rrsets: [],
  }
  const newZone = {
    ...oldZone,
    id: 'new-catalog.test.',
    name: 'new-catalog.test.',
    dnssec: false,
  }
  const oldStarted = deferred()
  const oldRelease = deferred()
  const oldFinished = deferred()
  const refreshedInventoryStarted = deferred()
  const refreshedInventoryRelease = deferred()
  let zonesReads = 0
  let afterSaveInventoryReads = 0
  let updateSaved = false
  let keyWasSupplied = false
  await page.route(`**${prefix}?*`, async (route) => {
    if (updateSaved) {
      afterSaveInventoryReads++
      refreshedInventoryStarted.resolve()
      await refreshedInventoryRelease.promise
    }
    return route.fulfill({
      json: { items: [server], total: 1, limit: 100, offset: 0 },
    })
  })
  await page.route(`**${prefix}/${serverId}/zones`, async (route) => {
    zonesReads++
    if (zonesReads === 1) {
      oldStarted.resolve()
      await oldRelease.promise
      try {
        await route.fulfill({ json: { items: [oldZone] } })
      } finally {
        oldFinished.resolve()
      }
    } else await route.fulfill({ json: { items: [newZone] } })
  })
  await page.route(`**${prefix}/${serverId}/zones/${newZone.id}`, (route) =>
    route.fulfill({ json: newZone }),
  )
  await page.route(`**${prefix}/${serverId}`, async (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({ json: server })
    const body = route.request().postDataJSON()
    const credential = body.connection?.secrets?.api_key
    keyWasSupplied = typeof credential === 'string' && credential.length > 0
    server = {
      ...server,
      updated_at: '2026-01-01T00:00:01Z',
    }
    updateSaved = true
    return route.fulfill({ json: server })
  })
  try {
    await page.goto(`/environments/${environmentId}/servers`)
    await oldStarted.promise
    expect(zonesReads).toBe(1)
    await page.getByRole('button', { name: 'Configure', exact: true }).click()
    const sheet = page.getByRole('dialog', { name: 'Configure connection' })
    await expect(sheet).toBeVisible()
    await sheet
      .getByLabel('Replace API key (optional)', { exact: true })
      .fill(crypto.randomUUID())
    await sheet
      .getByRole('button', { name: 'Save connection', exact: true })
      .click()
    // Hold the post-save inventory response so pending refresh work remains
    // visible until the obsolete zone response is deliberately completed.
    await refreshedInventoryStarted.promise
    await expect(
      sheet.getByRole('button', { name: 'Saving…', exact: true }),
    ).toBeDisabled()
    expect(updateSaved).toBe(true)
    expect(keyWasSupplied).toBe(true)
    oldRelease.resolve()
    refreshedInventoryRelease.resolve()
    await oldFinished.promise
    await expect(sheet).not.toBeVisible()
    await expect(
      page.getByRole('cell', { name: newZone.name, exact: true }),
    ).toBeVisible()
    await expect(
      page.getByText(openingURL, { exact: true }).first(),
    ).toBeVisible()
    await expect(
      page.getByRole('cell', { name: oldZone.name, exact: true }),
    ).toHaveCount(0)
    expect(zonesReads).toBe(2)
    expect(afterSaveInventoryReads).toBe(1)
  } finally {
    oldRelease.resolve()
    refreshedInventoryRelease.resolve()
    if (zonesReads > 0) await oldFinished.promise
  }
})
