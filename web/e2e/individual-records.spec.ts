import { expect, test } from '@playwright/test'

import type {
  DNSRecord,
  DNSRecordInput,
  Server,
  Zone,
} from '../src/lib/api/openapi.gen'
import { environmentId, mockApplicationReads } from './helpers/application'
import { directoryPage, zoneDirectory } from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

test('creates duplicate owners and edits and deletes individual records by ID', async ({
  page,
}) => {
  const serverId = '77777777-7777-4777-8777-777777777777'
  const zoneId = 'abcdef0123456789abcdef0123456789'
  const serverPath = `/api/v1/environments/${environmentId}/servers`
  const zonePath = `${serverPath}/${serverId}/zones`
  const detailPath = `${zonePath}/${zoneId}`
  const server: Server = {
    id: serverId,
    environment_id: environmentId,
    name: 'Fixture DNS',
    provider: 'fixture',
    provider_name: 'Fixture DNS',
    role: 'owner',
    configured_fields: [],
    settings: {},
    credential_configured: true,
    last_test_status: 'passed',
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
  }
  const zone: Zone = {
    zone_context: 'A'.repeat(43),
    id: zoneId,
    name: 'example.test.',
    kind: 'full',
    role: 'owner',
    rrsets: [],
    dnssec: true,
    capabilities: {
      update_zone_kinds: [],
      record_types: ['A', 'TXT', 'DNSKEY', 'DS', 'CERT'],
      custom_record_types: false,
      managed_record_types: [],
      record_model: 'records',
      delete_zone: false,
      write_rrsets: false,
      write_records: true,
      ttl: { automatic: true, minimum: 60, maximum: 86400 },
      view_soa: true,
      edit_soa: false,
      record_comments: true,
      max_record_comments: 1,
      record_options: [
        {
          key: 'pinned',
          label: 'Pinned',
          kind: 'boolean',
          read_only: false,
          requires_automatic_ttl: true,
          create: { types: ['A'], default: { boolean: false } },
        },
      ],
      dnssec: { inspect: true, key_metadata: true, signing: 'supported' },
      actions: [],
    },
  }
  const record: Omit<DNSRecordInput, 'content'> = {
    name: 'www.example.test.',
    type: 'A',
    ttl: 3600,
    comments: [],
  }
  let records: DNSRecord[] = [
    { ...record, id: 'first', content: '192.0.2.10', disabled: false },
    {
      ...record,
      id: 'second',
      resource_version: 'B'.repeat(43),
      content: '192.0.2.20',
      disabled: false,
      options: { pinned: { boolean: false } },
    },
  ]

  await mockApplicationReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route(
    (url) => url.pathname === serverPath,
    (route) =>
      route.fulfill({
        json: { items: [server], total: 1, limit: 50, offset: 0 },
      }),
  )
  await page.route(`**${serverPath}/${serverId}`, (route) =>
    route.fulfill({ json: server }),
  )
  await page.route(`**${zonePath}`, (route) =>
    route.fulfill({ json: { items: [zone] } }),
  )
  await page.route(zoneDirectory, (route) =>
    route.fulfill({ json: directoryPage(serverId, [zone]) }),
  )
  await page.route(`**${detailPath}`, (route) =>
    route.fulfill({
      json: {
        ...zone,
        records,
        serial: 2026112501,
        dnssec_details: {
          enabled: false,
          active: true,
          keys: [
            {
              id: 1,
              key_type: 'ksk',
              active: true,
              published: true,
              key_tag: 1,
              dnskey: '257 3 13 EXAMPLE',
              ds: ['1 13 2 EXAMPLE', '1 13 4 EXAMPLE'],
            },
          ],
        },
        published_rrsets: [
          { name: zone.name, type: 'DNSKEY', records: ['257 3 13 EXAMPLE'] },
          {
            name: zone.name,
            type: 'NS',
            records: ['ns1.provider.test.', 'ns2.provider.test.'],
          },
          {
            name: zone.name,
            type: 'SOA',
            ttl: 3600,
            records: [
              'ns1.example.net. hostmaster.example.net. 2026112501 10000 2400 604800 1800',
            ],
          },
        ],
      },
    }),
  )
  await page.route(`**${detailPath}/records`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      'create.' + 'A'.repeat(43),
    )
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toMatchObject({
      ...record,
      content: '192.0.2.40',
      ttl: 0,
      automatic_ttl: true,
      options: { pinned: { boolean: true } },
    })
    const created = {
      ...record,
      id: 'third',
      content: '192.0.2.40',
      ttl: 0,
      automatic_ttl: true,
      options: { pinned: { boolean: true } },
    }
    records.push(created)
    return route.fulfill({ status: 201, json: created })
  })
  await page.route(`**${detailPath}/records/second`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      (route.request().method() === 'DELETE' ? 'D' : 'B').repeat(43),
    )
    if (route.request().method() === 'DELETE') {
      records = records.filter(({ id }) => id !== 'second')
      return route.fulfill({ status: 204 })
    }
    expect(route.request().method()).toBe('PUT')
    expect(route.request().postDataJSON()).toMatchObject({
      ...record,
      content: '192.0.2.30',
      ttl: 0,
      automatic_ttl: true,
      options: { pinned: { boolean: true } },
    })
    const updated = {
      ...record,
      id: 'second',
      resource_version: 'C'.repeat(43),
      content: '192.0.2.30',
      disabled: false,
      ttl: 0,
      automatic_ttl: true,
      options: { pinned: { boolean: true } },
    }
    records = records.map((item) => (item.id === 'second' ? updated : item))
    return route.fulfill({ json: updated })
  })

  await page.goto(`/environments/${environmentId}/servers`)
  const zoneRow = page.getByRole('row').filter({ hasText: zone.name })
  await expect(zoneRow.getByText('Signed', { exact: true })).toBeVisible()
  await zoneRow.getByRole('link', { name: 'Edit', exact: true }).click()
  const zoneEntry = page
    .getByRole('navigation', { name: 'DNS zones' })
    .getByRole('button', { name: /example.test/ })
  await expect(zoneEntry.getByText('Signed', { exact: true })).toBeVisible()
  const row = (content: string) =>
    page.getByRole('row').filter({ hasText: content })
  const editor = page.getByRole('dialog')
  const value = editor.getByRole('group', { name: 'Record value', exact: true })
  const pinned = value.getByRole('checkbox', { name: 'Pinned' })
  await expect(row('192.0.2.10')).toBeVisible()
  await expect(page.getByText('Signing still active')).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'View DNSSEC details' }),
  ).toBeVisible()
  await expect(row('257 3 13 EXAMPLE')).toBeVisible()
  await expect(row('ns1.provider.test.')).toBeVisible()
  await expect(row('ns2.provider.test.')).toBeVisible()
  await expect(
    page.getByText('Records', { exact: true }).locator('..'),
  ).toHaveText('Records6')
  await expect(page.getByText('Showing 1–6 of 6 entries')).toBeVisible()
  await expect(row('1 13 4 EXAMPLE')).toHaveCount(0)
  await expect(page.getByText('SOA parameters', { exact: true })).toBeVisible()
  await expect(
    page.getByText('ns1.example.net.', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByText('hostmaster.example.net.', { exact: true }),
  ).toBeVisible()
  await expect(
    page.getByRole('button', { name: /(?:Create|Edit) SOA RRset/ }),
  ).toHaveCount(0)
  await row('192.0.2.10').getByRole('button', { name: 'Edit' }).click()
  await expect(editor.getByRole('checkbox', { name: 'Pinned' })).toHaveCount(0)
  await editor.getByRole('button', { name: 'Cancel' }).click()
  await row('192.0.2.20').getByRole('button', { name: 'Edit' }).click()
  await expect(
    editor.getByRole('textbox', { name: 'IPv4 address' }),
  ).toHaveCount(1)
  await expect(editor.getByRole('button', { name: '+ value' })).toHaveCount(0)
  await editor.getByRole('textbox', { name: 'IPv4 address' }).fill('192.0.2.30')
  await expect(pinned).not.toBeChecked()
  await pinned.check()
  await expect(editor.getByLabel('TTL', { exact: true })).toHaveValue('Auto')
  await editor.getByRole('button', { name: 'Save record' }).click()
  await expect(row('192.0.2.30')).toBeVisible()

  await row('192.0.2.30').getByRole('button', { name: 'Edit' }).click()
  await page.route(
    `**${detailPath}/records/second`,
    (route) => {
      expect(route.request().headers()['izena-expected-version']).toBe(
        'C'.repeat(43),
      )
      records = records.map((item) =>
        item.id === 'second'
          ? {
              ...item,
              resource_version: 'D'.repeat(43),
              options: { pinned: { boolean: false } },
            }
          : item,
      )
      return route.fulfill({
        status: 412,
        json: {
          status: 412,
          code: 'dns_version_mismatch',
          detail: 'Changed',
          title: 'Conflict',
          errors: [],
        },
      })
    },
    { times: 1 },
  )
  await editor.getByRole('button', { name: 'Save record' }).click()
  await expect(
    editor.getByRole('region', { name: 'Current DNS data' }),
  ).toContainText('Pinned · No')
  await expect(pinned).toBeChecked()
  await editor.getByRole('button', { name: 'Cancel' }).click()

  await page.getByRole('button', { name: '+ Record' }).click()
  await expect(pinned).not.toBeChecked()
  await editor.getByLabel('Record type', { exact: true }).click()
  await expect(
    page.getByRole('option', { name: /^(DNSKEY|DS|CERT|Other)/ }),
  ).toHaveCount(0)
  await page.getByRole('option', { name: /^TXT/ }).click()
  await expect(pinned).toHaveCount(0)
  await editor.getByLabel('Record type', { exact: true }).click()
  await page.getByRole('option', { name: /^A / }).click()
  await pinned.check()
  await editor.getByRole('button', { name: '+ comment' }).click()
  await expect(editor.getByRole('button', { name: '+ comment' })).toHaveCount(0)
  await editor.getByRole('button', { name: 'Remove comment 1' }).click()
  await editor.getByLabel('Owner name').fill('www')
  await editor.getByRole('textbox', { name: 'IPv4 address' }).fill('192.0.2.40')
  await editor.getByRole('button', { name: 'Create record' }).click()
  await expect(row('192.0.2.40')).toBeVisible()
  await row('192.0.2.40').getByRole('button', { name: 'Edit' }).click()
  await expect(pinned).toBeChecked()
  await editor.getByRole('button', { name: 'Cancel' }).click()

  await row('192.0.2.30')
    .getByRole('button', { name: 'Del', exact: true })
    .click()
  await editor.getByRole('button', { name: 'Delete record' }).click()
  await expect(row('192.0.2.30')).toHaveCount(0)
  await expect(row('192.0.2.10')).toBeVisible()
  await expect(row('192.0.2.40')).toBeVisible()
})
