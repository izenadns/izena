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

const memberId = '44444444-4444-4444-8444-444444444444'
const additionalMemberId = '55555555-5555-4555-8555-555555555555'
const groupId = '66666666-6666-4666-8666-666666666666'
const accountId = '77777777-7777-4777-8777-777777777777'
const openingUser = {
  id: memberId,
  display_name: 'Opening member',
  email: 'opening@example.test',
  identity_provider: 'local',
  status: 'active',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}
const uncertainWrite = {
  ...problem(503),
  code: 'dependency_unavailable',
  detail: 'The write result could not be confirmed.',
}

test.beforeEach(async ({ page }) => {
  await mockApplicationReads(page, true)
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({ json: session }),
  )
  await page.route('**/api/v1/system/administrators', (route) =>
    route.fulfill({ json: [] }),
  )
  await page.route('**/api/v1/users?*', (route) =>
    route.fulfill({
      json: { items: [openingUser], total: 1, limit: 100, offset: 0 },
    }),
  )
})

for (const editing of [false, true]) {
  test(`${editing ? 'edits' : 'creates'} group metadata when the member catalog is unavailable`, async ({
    page,
  }) => {
    let group = {
      id: groupId,
      name: 'Operators',
      description: 'DNS operations',
      member_ids: editing ? [memberId] : [],
    }
    const writes: { method: string; body: unknown }[] = []
    await page.route('**/api/v1/users?*', (route) =>
      route.fulfill({ status: 503, json: problem(503) }),
    )
    await page.route('**/api/v1/groups**', (route) => {
      const method = route.request().method()
      if (method === 'GET')
        return route.fulfill({
          json: {
            items: editing || writes.length ? [group] : [],
            total: editing || writes.length ? 1 : 0,
          },
        })
      const body = route.request().postDataJSON()
      writes.push({ method, body })
      group = { ...group, ...body }
      return route.fulfill({
        status: method === 'POST' ? 201 : 200,
        json: group,
      })
    })
    await page.goto('/identities?tab=groups')
    const action = editing
      ? page
          .getByRole('tabpanel', { name: /^Groups/ })
          .getByRole('button', { name: 'Edit', exact: true })
      : page.getByRole('button', { name: 'Create group', exact: true })
    await action.click()
    const sheet = page.getByRole('dialog')
    await expect(
      sheet.getByText(
        'Users could not be loaded. Refresh before changing membership.',
      ),
    ).toBeVisible()
    await expect(
      sheet.getByRole('button', { name: /^Choose members/ }),
    ).toBeDisabled()
    await sheet
      .getByRole('textbox', { name: 'Name', exact: true })
      .fill('Updated operators')
    await sheet
      .getByRole('textbox', { name: 'Description', exact: true })
      .fill('Updated description')
    const save = sheet.getByRole('button', {
      name: editing ? 'Save changes' : 'Create group',
      exact: true,
    })
    await expect(save).toBeEnabled()
    await save.click()
    await expect(sheet).not.toBeVisible()
    expect(writes).toEqual([
      {
        method: editing ? 'PATCH' : 'POST',
        body: { name: 'Updated operators', description: 'Updated description' },
      },
    ])
    expect(group.member_ids).toEqual(editing ? [memberId] : [])
  })
}

test('saves restored group membership after an applied write loses its response', async ({
  page,
}) => {
  let group = {
    id: groupId,
    name: 'Operators',
    description: 'Keep this profile',
    member_ids: [memberId],
  }
  const writes: { method: string; body: unknown }[] = []
  await page.route('**/api/v1/users?*', (route) =>
    route.fulfill({
      json: {
        items: [
          openingUser,
          {
            ...openingUser,
            id: additionalMemberId,
            display_name: 'Additional member',
            email: 'additional@example.test',
          },
        ],
        total: 2,
        limit: 100,
        offset: 0,
      },
    }),
  )
  await page.route('**/api/v1/groups**', (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({
        json: { items: [group], total: 1, limit: 20, offset: 0 },
      })
    const body = route.request().postDataJSON()
    writes.push({ method: route.request().method(), body })
    group = { ...group, member_ids: body.user_ids }
    return route.fulfill(
      writes.length === 1
        ? { status: 503, json: uncertainWrite }
        : { json: group },
    )
  })
  await page.goto('/identities?tab=groups')
  await page
    .getByRole('tabpanel', { name: /^Groups/ })
    .getByRole('button', { name: 'Edit', exact: true })
    .click()
  const sheet = page.getByRole('dialog', { name: 'Edit group' })
  await sheet.getByRole('button', { name: /^Choose members/ }).click()
  await sheet.getByRole('checkbox', { name: /Additional member/ }).check()
  await sheet.getByRole('searchbox').press('Escape')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet.getByRole('alert')).toBeVisible()

  await sheet.getByRole('button', { name: /^Choose members/ }).click()
  await sheet.getByRole('checkbox', { name: /Additional member/ }).uncheck()
  await expect(
    sheet.getByRole('checkbox', { name: /Opening member/ }),
  ).toBeChecked()
  await sheet.getByRole('searchbox').press('Escape')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()

  expect(writes).toEqual([
    { method: 'PUT', body: { user_ids: [memberId, additionalMemberId] } },
    { method: 'PUT', body: { user_ids: [memberId] } },
  ])
  expect(group.member_ids).toEqual([memberId])
  expect(group.description).toBe('Keep this profile')
})

test('saves a restored service account name without overwriting untouched fields', async ({
  page,
}) => {
  let account = {
    id: accountId,
    name: 'Automation',
    description: 'Opening description',
    status: 'active',
    created_at: '2026-01-01T00:00:00Z',
  }
  const writes: unknown[] = []
  await page.route('**/api/v1/service-accounts**', (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({
        json: { items: [account], total: 1, limit: 20, offset: 0 },
      })
    const body = route.request().postDataJSON()
    writes.push(body)
    account = { ...account, ...body, description: 'Changed elsewhere' }
    return route.fulfill(
      writes.length === 1
        ? { status: 503, json: uncertainWrite }
        : { json: account },
    )
  })
  await page.goto('/identities?tab=service-accounts')
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const sheet = page.getByRole('dialog', { name: 'Edit service account' })
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Changed')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet.getByRole('alert')).toBeVisible()

  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Automation')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()

  expect(writes).toEqual([{ name: 'Changed' }, { name: 'Automation' }])
  expect(account.name).toBe('Automation')
  expect(account.description).toBe('Changed elsewhere')
})

test('retains a created group when retrying an uncertain membership write', async ({
  page,
}) => {
  let group = {
    id: groupId,
    name: 'New operators',
    description: '',
    member_ids: [] as string[],
  }
  let creations = 0
  const profileWrites: unknown[] = []
  const memberWrites: unknown[] = []
  await page.route('**/api/v1/groups**', (route) => {
    const method = route.request().method()
    if (method === 'GET')
      return route.fulfill({
        json: {
          items: creations ? [group] : [],
          total: creations,
          limit: 20,
          offset: 0,
        },
      })
    if (method === 'POST') {
      creations += 1
      return route.fulfill({ status: 201, json: group })
    }
    const body = route.request().postDataJSON()
    if (method === 'PATCH') {
      profileWrites.push(body)
      return route.fulfill({ json: group })
    }
    expect(new URL(route.request().url()).pathname).toBe(
      `/api/v1/groups/${groupId}/members`,
    )
    memberWrites.push(body)
    group = { ...group, member_ids: body.user_ids }
    return route.fulfill(
      memberWrites.length === 1
        ? { status: 503, json: uncertainWrite }
        : { json: group },
    )
  })
  await page.goto('/identities?tab=groups')
  await page.getByRole('button', { name: 'Create group', exact: true }).click()
  const sheet = page.getByRole('dialog')
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill(group.name)
  await sheet.getByRole('button', { name: /^Choose members/ }).click()
  await sheet.getByRole('checkbox', { name: /Opening member/ }).check()
  await sheet.getByRole('searchbox').press('Escape')
  await sheet.getByRole('button', { name: 'Create group', exact: true }).click()
  await expect(sheet.getByRole('alert')).toBeVisible()

  await sheet.getByRole('button', { name: /^Choose members/ }).click()
  await sheet.getByRole('checkbox', { name: /Opening member/ }).uncheck()
  await sheet.getByRole('searchbox').press('Escape')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()

  expect(creations).toBe(1)
  expect(profileWrites).toEqual([])
  expect(memberWrites).toEqual([{ user_ids: [memberId] }, { user_ids: [] }])
  expect(group.member_ids).toEqual([])
})

test('saves a restored group profile after an unconfirmed profile write', async ({
  page,
}) => {
  let group = {
    id: groupId,
    name: 'Operators',
    description: 'Keep this description',
    member_ids: [memberId],
  }
  const writes: { method: string; body: unknown }[] = []
  await page.route('**/api/v1/groups**', (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({
        json: { items: [group], total: 1, limit: 20, offset: 0 },
      })
    const body = route.request().postDataJSON()
    writes.push({ method: route.request().method(), body })
    group = { ...group, ...body }
    return route.fulfill(
      writes.length === 1
        ? { status: 503, json: uncertainWrite }
        : { json: group },
    )
  })
  await page.goto('/identities?tab=groups')
  await page
    .getByRole('tabpanel', { name: /^Groups/ })
    .getByRole('button', { name: 'Edit', exact: true })
    .click()
  const sheet = page.getByRole('dialog', { name: 'Edit group' })
  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Changed')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet.getByRole('alert')).toBeVisible()

  await sheet
    .getByRole('textbox', { name: 'Name', exact: true })
    .fill('Operators')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()

  expect(writes).toEqual([
    { method: 'PATCH', body: { name: 'Changed' } },
    { method: 'PATCH', body: { name: 'Operators' } },
  ])
  expect(group.name).toBe('Operators')
  expect(group.description).toBe('Keep this description')
  expect(group.member_ids).toEqual([memberId])
})

test('saves a restored user name after an uncertain response', async ({
  page,
}) => {
  let user = { ...openingUser }
  const writes: unknown[] = []
  await page.route('**/api/v1/users**', (route) => {
    if (route.request().method() === 'GET')
      return route.fulfill({
        json: { items: [user], total: 1, limit: 20, offset: 0 },
      })
    const body = route.request().postDataJSON()
    writes.push(body)
    user = { ...user, ...body }
    return route.fulfill(
      writes.length === 1
        ? { status: 503, json: uncertainWrite }
        : { json: user },
    )
  })
  await page.goto('/identities')
  await page.getByRole('button', { name: 'Edit', exact: true }).click()
  const sheet = page.getByRole('dialog', { name: 'Edit user' })
  await sheet.getByRole('textbox', { name: 'Display name' }).fill('Changed')
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet.getByRole('alert')).toBeVisible()

  await sheet
    .getByRole('textbox', { name: 'Display name' })
    .fill(openingUser.display_name)
  await sheet.getByRole('button', { name: 'Save changes', exact: true }).click()
  await expect(sheet).not.toBeVisible()

  expect(writes).toEqual([
    { display_name: 'Changed' },
    { display_name: openingUser.display_name },
  ])
  expect(user.display_name).toBe(openingUser.display_name)
  expect(user.email).toBe(openingUser.email)
})

test('saves a restored connection name without sending untouched settings or credentials', async ({
  page,
}) => {
  await mockPowerDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  let server = {
    role: 'owner',
    id: accountId,
    environment_id: environmentId,
    name: 'Primary DNS',
    provider: 'powerdns-authoritative',
    provider_name: 'PowerDNS Authoritative',
    settings: { base_url: 'https://dns.example.test', server_id: 'localhost' },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key', 'ca_bundle_pem'],
    last_test_status: 'passed',
    last_test_code: 'ok',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  const writes: unknown[] = []
  await page.route(
    `**/api/v1/environments/${environmentId}/servers?*`,
    (route) =>
      route.fulfill({
        json: { items: [server], total: 1, limit: 100, offset: 0 },
      }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${accountId}`,
    (route) => {
      const body = route.request().postDataJSON()
      writes.push(body)
      server = {
        ...server,
        ...body,
        configured_fields: server.configured_fields.filter(
          (field) => field !== 'ca_bundle_pem',
        ),
      }
      return route.fulfill(
        writes.length === 1
          ? { status: 503, json: uncertainWrite }
          : { json: server },
      )
    },
  )
  await page.goto(`/environments/${environmentId}/servers`)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  const sheet = page.getByRole('dialog', { name: 'Configure connection' })
  await sheet.getByRole('textbox', { name: 'Friendly name' }).fill('Changed')
  await sheet.getByRole('button', { name: 'Save connection' }).click()
  await expect(sheet.getByRole('alert')).toBeVisible()

  await sheet
    .getByRole('textbox', { name: 'Friendly name' })
    .fill('Primary DNS')
  await sheet.getByRole('button', { name: 'Save connection' }).click()
  await expect(sheet).not.toBeVisible()

  expect(writes).toEqual([{ name: 'Changed' }, { name: 'Primary DNS' }])
  expect(server.name).toBe('Primary DNS')
  expect(server.settings.server_id).toBe('localhost')
  expect(server.credential_configured).toBe(true)
  expect(server.configured_fields).not.toContain('ca_bundle_pem')
})

test('keeps the API key draft after an uncertain rotation', async ({
  page,
}) => {
  await mockPowerDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  const server = {
    role: 'owner',
    id: accountId,
    environment_id: environmentId,
    name: 'Primary DNS',
    provider: 'powerdns-authoritative',
    provider_name: 'PowerDNS Authoritative',
    settings: { base_url: 'https://dns.example.test', server_id: 'localhost' },
    credential_configured: true,
    configured_fields: ['base_url', 'server_id', 'api_key'],
    last_test_status: 'passed',
    last_test_code: 'ok',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  const changedKey = crypto.randomUUID()
  const writes: boolean[] = []
  await page.route(
    `**/api/v1/environments/${environmentId}/servers?*`,
    (route) =>
      route.fulfill({
        json: { items: [server], total: 1, limit: 100, offset: 0 },
      }),
  )
  await page.route(
    `**/api/v1/environments/${environmentId}/servers/${accountId}`,
    (route) => {
      if (route.request().method() === 'GET')
        return route.fulfill({ json: server })
      const body = route.request().postDataJSON()
      writes.push(
        Object.keys(body).length === 1 &&
          body.connection?.provider === 'powerdns-authoritative' &&
          body.connection?.secrets?.api_key === changedKey,
      )
      return route.fulfill(
        writes.length === 1
          ? { status: 503, json: uncertainWrite }
          : { json: server },
      )
    },
  )

  await page.goto(`/environments/${environmentId}/servers`)
  await page.getByRole('button', { name: 'Configure', exact: true }).click()
  const sheet = page.getByRole('dialog', { name: 'Configure connection' })
  const key = sheet.getByLabel('Replace API key (optional)')
  const save = sheet.getByRole('button', { name: 'Save connection' })
  await key.fill(changedKey)
  await save.click()
  await expect(sheet.getByRole('alert')).toBeVisible()
  await expect(key).toHaveValue(changedKey)
  expect(writes).toEqual([true])

  await save.click()
  await expect(sheet).not.toBeVisible()
  expect(writes).toEqual([true, true])
})
