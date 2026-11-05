import { expect, test } from '@playwright/test'
import { mockSystemCapabilities } from './helpers/application'

import { mockEnvironmentCatalog } from './helpers/environment-catalog'

const environmentId = '11111111-1111-4111-8111-111111111111'
const serverId = '22222222-2222-4222-8222-222222222222'
const zoneId = 'example.test.'
const prefix = `/api/v1/environments/${environmentId}`
const zonePath = `${prefix}/servers/${serverId}/zones/${zoneId}`
const owner = 'service.example.test.'
const originalComments = [
  {
    content: '  keep this comment  ',
    account: 'original-author',
    modified_at: '2026-01-01T00:00:00Z',
  },
]

async function editor(
  page: import('@playwright/test').Page,
  type: string,
  content: string,
  mode: 'edit' | 'create' = 'edit',
  comments = originalComments,
) {
  let submitted:
    | {
        name: string
        type: string
        ttl: number
        records: { content: string; disabled: boolean }[]
        comments: typeof originalComments
      }
    | undefined
  const environment = {
    id: environmentId,
    name: 'Alpha',
    role: 'owner',
  }
  const server = {
    role: 'owner',
    id: serverId,
    environment_id: environmentId,
    name: 'Primary DNS',
    base_url: 'https://dns.example.test',
    server_id: 'localhost',
    last_test_status: 'passed',
    api_key_configured: true,
    ca_bundle_configured: false,
  }
  const zone = {
    role: 'owner',
    id: zoneId,
    name: zoneId,
    kind: 'native',
    rrsets: [
      {
        name: type === 'SOA' ? zoneId : owner,
        type,
        ttl: 300,
        records: [{ content, disabled: type !== 'SOA' }],
        comments: type === 'SOA' ? [] : comments,
      },
    ],
  }
  await page.route('**/api/v1/**', (route) => route.abort('blockedbyclient'))
  await mockSystemCapabilities(page, true)
  await mockEnvironmentCatalog(page, [environment])
  await page.route('**/api/v1/session', (route) =>
    route.fulfill({
      json: {
        user_id: environmentId,
        email: 'admin@example.test',
        display_name: 'Admin',
        identity_provider: 'local',
        password_change_required: false,
        csrf_token: 'csrf',
        password_policy: { min_length: 12, max_length: 72 },
      },
    }),
  )
  await page.route(`**${prefix}`, (route) =>
    route.fulfill({ json: environment }),
  )
  await page.route(`**${prefix}/servers?*`, (route) =>
    route.fulfill({
      json: { items: [server], total: 1, limit: 100, offset: 0 },
    }),
  )
  await page.route(`**${prefix}/servers/${serverId}`, (route) =>
    route.fulfill({ json: server }),
  )
  await page.route(`**${prefix}/servers/${serverId}/zones`, (route) =>
    route.fulfill({ json: [zone] }),
  )
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: zone }))
  await page.route(`**${zonePath}/dnssec`, (route) =>
    route.fulfill({ json: { enabled: false, keys: [] } }),
  )
  await page.route(`**${prefix}/audit-events?*`, (route) =>
    route.fulfill({ json: { items: [], next_cursor: null } }),
  )
  await page.route(`**${zonePath}/rrsets`, (route) => {
    submitted = route.request().postDataJSON()
    return route.fulfill({ json: submitted })
  })
  await page.goto(`/environments/${environmentId}/zones`)
  await page
    .getByRole('button', {
      name:
        mode === 'create'
          ? '+ RRset'
          : type === 'SOA'
            ? 'Edit SOA RRset'
            : 'Edit',
      exact: true,
    })
    .click()
  return { dialog: page.getByRole('dialog'), submitted: () => submitted }
}

test('comment edits preserve multiline text and each duplicate comment attribution', async ({
  page,
}) => {
  const comments = [
    { ...originalComments[0]!, content: '  First line\nSecond line  ' },
    {
      ...originalComments[0]!,
      content: 'Duplicate',
      account: 'removed-author',
    },
    {
      ...originalComments[0]!,
      content: 'Duplicate',
      account: 'retained-author',
    },
  ]
  const { dialog, submitted } = await editor(
    page,
    'A',
    '192.0.2.1',
    'edit',
    comments,
  )
  await expect(
    dialog.getByRole('textbox', { name: 'Comment 1', exact: true }),
  ).toHaveValue(comments[0]!.content)
  await dialog.getByRole('button', { name: '+ comment', exact: true }).click()
  await dialog
    .getByRole('textbox', { name: 'Comment 4', exact: true })
    .fill('New note\nSecond line')
  await dialog
    .getByRole('button', { name: 'Remove comment 2', exact: true })
    .click()
  await expect(
    dialog.getByRole('textbox', { name: 'Comment 3', exact: true }),
  ).toHaveValue('New note\nSecond line')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.comments).toEqual([
    comments[0],
    comments[2],
    {
      content: 'New note\nSecond line',
      account: 'izena-ui',
      modified_at: expect.any(String),
    },
  ])
})

for (const { timing, draftType } of [
  { timing: 'already present', draftType: 'A' },
  { timing: 'created while editing', draftType: 'A' },
  { timing: 'already present', draftType: 'TYPE1' },
] as const) {
  test(`new RRset preserves an existing RRset ${timing}${draftType === 'A' ? '' : ' through a numeric alias'}`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(
      page,
      'A',
      '192.0.2.10',
      'create',
    )
    const duplicateOwner = timing === 'already present' ? 'SERVICE' : '@'
    if (timing === 'created while editing')
      await page.route(`**${zonePath}`, (route) =>
        route.fulfill({
          json: {
            id: zoneId,
            name: zoneId,
            rrsets: [
              {
                name: zoneId,
                type: 'A',
                ttl: 300,
                records: [{ content: '192.0.2.11', disabled: false }],
                comments: originalComments,
              },
            ],
          },
        }),
      )
    await dialog.getByLabel('Owner name', { exact: true }).fill(duplicateOwner)
    if (draftType !== 'A') {
      await dialog
        .getByRole('combobox', { name: 'Record type', exact: true })
        .click()
      await page
        .getByRole('option', { name: 'Other / raw', exact: true })
        .click()
      await dialog
        .getByLabel('Custom record type', { exact: true })
        .fill(draftType)
    }
    const contentField = dialog.getByLabel(
      draftType === 'A' ? 'IPv4 address' : 'Presentation-format content',
      { exact: true },
    )
    await contentField.fill('192.0.2.99')
    await dialog
      .getByRole('button', { name: 'Create RRset', exact: true })
      .click()
    await expect(dialog.getByRole('alert')).toContainText(
      'This RRset already exists. Edit it instead.',
    )
    expect(submitted()).toBeUndefined()
    await expect(contentField).toHaveValue('192.0.2.99')
  })
}

for (const { type, content } of [
  {
    type: 'TYPE6',
    content: 'ns.example.test. hostmaster.example.test. 1 3600 600 86400 300',
  },
  { type: 'TYPE48', content: '257 3 13 AQID' },
]) {
  test(`new RRset rejects the managed numeric alias ${type}`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(
      page,
      'A',
      '192.0.2.10',
      'create',
    )
    await dialog.getByLabel('Owner name', { exact: true }).fill('@')
    await dialog
      .getByRole('combobox', { name: 'Record type', exact: true })
      .click()
    await page.getByRole('option', { name: 'Other / raw', exact: true }).click()
    const customType = dialog.getByLabel('Custom record type', { exact: true })
    await customType.fill(type)
    await dialog
      .getByLabel('Presentation-format content', { exact: true })
      .fill(content)
    await dialog
      .getByRole('button', { name: 'Create RRset', exact: true })
      .click()
    await expect(customType).toHaveAttribute('aria-invalid', 'true')
    await expect(
      dialog.getByText('This record type is managed by PowerDNS.', {
        exact: true,
      }),
    ).toBeVisible()
    expect(submitted()).toBeUndefined()
  })
}

test('new RRset accepts an unknown private numeric type', async ({ page }) => {
  const { dialog, submitted } = await editor(page, 'A', '192.0.2.10', 'create')
  await dialog.getByLabel('Owner name', { exact: true }).fill('private')
  await dialog
    .getByRole('combobox', { name: 'Record type', exact: true })
    .click()
  await page.getByRole('option', { name: 'Other / raw', exact: true }).click()
  await dialog
    .getByLabel('Custom record type', { exact: true })
    .fill('TYPE65280')
  await dialog
    .getByLabel('Presentation-format content', { exact: true })
    .fill('\\# 4 01020304')
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()).toMatchObject({
    name: 'private.example.test.',
    type: 'TYPE65280',
    records: [{ content: '\\# 4 01020304', disabled: false }],
  })
})

for (const record of [
  {
    type: 'TLSA',
    defaults: [
      ['Usage', '0'],
      ['Selector', '0'],
      ['Matching type', '0'],
    ],
    contentLabel: 'Association data',
    expected: '0 0 0 AABBCCDD',
  },
  {
    type: 'SSHFP',
    defaults: [
      ['Algorithm', '1'],
      ['Fingerprint type', '1'],
    ],
    contentLabel: 'Fingerprint',
    expected: '1 1 AABBCCDD',
  },
] as const) {
  test(`new ${record.type} submits its displayed defaults without selecting them`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(
      page,
      'A',
      '192.0.2.10',
      'create',
    )
    await dialog
      .getByRole('combobox', { name: 'Record type', exact: true })
      .click()
    await page
      .getByRole('option', { name: new RegExp(`^${record.type} `) })
      .click()
    await dialog.getByLabel('Owner name', { exact: true }).fill('unused')
    for (const [label, value] of record.defaults)
      await expect(
        dialog.getByRole('combobox', { name: label, exact: true }),
      ).toContainText(value)
    await dialog
      .getByLabel(record.contentLabel, { exact: true })
      .fill('AABBCCDD')
    await dialog
      .getByRole('button', { name: 'Create RRset', exact: true })
      .click()
    await expect(dialog).not.toBeVisible()
    expect(submitted()?.records).toEqual([
      { content: record.expected, disabled: false },
    ])
  })
}

test('new RRset locks its draft while checking current zone data', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(page, 'A', '192.0.2.10', 'create')
  await dialog.getByLabel('Owner name', { exact: true }).fill('unused')
  await dialog.getByLabel('IPv4 address', { exact: true }).fill('192.0.2.99')
  let releaseRead!: () => void
  let startRead!: () => void
  const reading = new Promise<void>((resolve) => {
    startRead = resolve
  })
  const released = new Promise<void>((resolve) => {
    releaseRead = resolve
  })
  await page.route(`**${zonePath}`, async (route) => {
    startRead()
    await released
    await route.fulfill({ json: { id: zoneId, name: zoneId, rrsets: [] } })
  })
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await reading
  try {
    await expect(
      dialog.getByLabel('Owner name', { exact: true }),
    ).toBeDisabled()
    await expect(
      dialog.getByRole('combobox', { name: 'Record type', exact: true }),
    ).toBeDisabled()
    await expect(dialog.getByLabel('TTL', { exact: true })).toBeDisabled()
    await expect(
      dialog.getByLabel('IPv4 address', { exact: true }),
    ).toBeDisabled()
    await expect(
      dialog.getByRole('button', { name: '+ comment', exact: true }),
    ).toBeDisabled()
    await expect(
      dialog.getByRole('button', { name: 'Cancel', exact: true }),
    ).toBeDisabled()
    expect(submitted()).toBeUndefined()
  } finally {
    releaseRead()
  }
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.name).toBe('unused.example.test.')
})

test('new RRset keeps its draft when the existence check fails and can retry', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(page, 'A', '192.0.2.10', 'create')
  await dialog.getByLabel('Owner name', { exact: true }).fill('@')
  await dialog.getByLabel('IPv4 address', { exact: true }).fill('192.0.2.99')
  const fail = (route: import('@playwright/test').Route) =>
    route.fulfill({
      status: 503,
      json: {
        title: 'Unavailable',
        status: 503,
        detail: 'The zone is unavailable.',
        errors: [],
      },
    })
  await page.route(`**${zonePath}`, fail)
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await expect(dialog.getByRole('alert')).toContainText(
    'The zone is unavailable.',
  )
  expect(submitted()).toBeUndefined()
  await page.unroute(`**${zonePath}`, fail)
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.records).toEqual([
    { content: '192.0.2.99', disabled: false },
  ])
})

test('structured SRV fields keep their identity while cleared or completed out of order', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(
    page,
    'SRV',
    '10 0 443 host.example.test.',
  )
  await dialog
    .getByRole('spinbutton', { name: 'Priority', exact: true })
    .fill('')
  await expect(
    dialog.getByRole('spinbutton', { name: 'Weight', exact: true }),
  ).toHaveValue('0')
  await expect(
    dialog.getByRole('spinbutton', { name: 'Port', exact: true }),
  ).toHaveValue('443')
  await expect(
    dialog.getByRole('textbox', { name: 'Server', exact: true }),
  ).toHaveValue('host.example.test.')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog.getByText(/Priority is required/)).toBeVisible()
  await expect(
    dialog.getByRole('spinbutton', { name: 'Priority', exact: true }),
  ).toBeFocused()
  await expect(
    dialog.getByRole('spinbutton', { name: 'Priority', exact: true }),
  ).toHaveAttribute('aria-describedby', 'rrset-records-error')
  expect(submitted()).toBeUndefined()
  await dialog
    .getByRole('spinbutton', { name: 'Priority', exact: true })
    .fill('12')
  const port = dialog.getByRole('spinbutton', { name: 'Port', exact: true })
  await port.fill('65536')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog.getByText('Port is too large.')).toBeVisible()
  await expect(port).toBeFocused()
  expect(submitted()).toBeUndefined()
  await port.fill('65535')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.records).toEqual([
    { content: '12 0 65535 host.example.test.', disabled: true },
  ])
  expect(submitted()?.comments).toEqual(originalComments)
})

test('multi-chunk TXT remains raw and survives a TTL-only edit verbatim', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(page, 'TXT', '"one" "two"')
  await expect(
    dialog.getByRole('textbox', {
      name: 'Presentation-format content',
      exact: true,
    }),
  ).toHaveValue('"one" "two"')
  await expect(
    dialog.getByRole('textbox', {
      name: 'Presentation-format content',
      exact: true,
    }),
  ).toHaveAccessibleDescription(
    'This record uses raw presentation format to preserve quoted chunks, escapes, and other syntax exactly.',
  )
  await dialog.getByRole('spinbutton', { name: 'TTL', exact: true }).fill('600')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.records).toEqual([
    { content: '"one" "two"', disabled: true },
  ])
  expect(submitted()?.ttl).toBe(600)
})

for (const failure of ['transport', 'unreadable response'] as const) {
  test(`a ${failure} failure keeps the RRset draft visible and allows a retry`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(page, 'A', '192.0.2.10')
    const fail = (route: import('@playwright/test').Route) =>
      failure === 'transport'
        ? route.abort('failed')
        : route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: '{',
          })
    await page.route(`**${zonePath}/rrsets`, fail)
    await dialog.getByLabel('TTL', { exact: true }).fill('600')
    await dialog
      .getByRole('button', { name: 'Replace RRset', exact: true })
      .click()
    await expect(dialog.getByRole('alert')).toContainText(
      'The service is temporarily unavailable.',
    )
    await expect(dialog.getByLabel('TTL', { exact: true })).toHaveValue('600')
    expect(submitted()).toBeUndefined()
    await page.unroute(`**${zonePath}/rrsets`, fail)
    await dialog
      .getByRole('button', { name: 'Replace RRset', exact: true })
      .click()
    await expect(dialog).not.toBeVisible()
    expect(submitted()?.ttl).toBe(600)
  })
}

test('validation focuses the actual invalid field in a later record without changing disabled flags', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(
    page,
    'SRV',
    '10 0 443 host.example.test.',
  )
  await dialog.getByRole('button', { name: '+ value', exact: true }).click()
  await dialog.getByLabel('Priority', { exact: true }).nth(1).fill('20')
  await dialog.getByLabel('Weight', { exact: true }).nth(1).fill('0')
  await dialog
    .getByLabel('Server', { exact: true })
    .nth(1)
    .fill('other.example.test.')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog.getByLabel('Port', { exact: true }).nth(1)).toBeFocused()
  await expect(
    dialog.getByLabel('Priority', { exact: true }).first(),
  ).toHaveAttribute('aria-invalid', 'false')
  expect(submitted()).toBeUndefined()
  await dialog.getByLabel('Port', { exact: true }).nth(1).fill('8443')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.records).toEqual([
    { content: '10 0 443 host.example.test.', disabled: true },
    { content: '20 0 8443 other.example.test.', disabled: false },
  ])
})

for (const record of [
  { type: 'NAPTR', content: '100 10 "S" "SIP+D2U" "" _sip._udp.example.test.' },
  { type: 'HTTPS', content: '1 .' },
  { type: 'SVCB', content: '1 .' },
]) {
  test(`valid ${record.type} permits its empty optional fields and submits`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(
      page,
      record.type,
      record.content,
    )
    await dialog
      .getByRole('button', { name: 'Replace RRset', exact: true })
      .click()
    await expect(dialog).not.toBeVisible()
    expect(submitted()?.records).toEqual([
      { content: record.content, disabled: true },
    ])
  })
}

for (const record of [
  {
    type: 'SRV',
    content: '10 0 443 host.example.test.',
    fields: [
      ['Priority', '10'],
      ['Weight', '0'],
      ['Port', '443'],
      ['Server', 'host.example.test.'],
    ],
  },
  {
    type: 'MX',
    content: '10 mail.example.test.',
    fields: [
      ['Preference', '10'],
      ['Mail exchanger', 'mail.example.test.'],
    ],
  },
  {
    type: 'SOA',
    content:
      'ns.example.test. hostmaster.example.test. 1 10800 3600 604800 3600',
    fields: [
      ['Primary nameserver', 'ns.example.test.'],
      ['Responsible mailbox', 'hostmaster.example.test.'],
      ['Refresh', '10800'],
      ['Retry', '3600'],
      ['Expire', '604800'],
      ['Negative TTL', '3600'],
    ],
  },
]) {
  test(`${record.type} can clear each field and refill all fields in reverse order`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(
      page,
      record.type,
      record.content,
    )
    if (record.type === 'SOA') {
      await expect(dialog.getByLabel('Serial', { exact: true })).toHaveCount(0)
      await expect(dialog.getByRole('checkbox')).toHaveCount(0)
      await expect(
        dialog.getByRole('button', { name: '+ comment', exact: true }),
      ).toHaveCount(0)
      await expect(
        dialog.getByLabel('Owner name', { exact: true }),
      ).toHaveValue('@')
    }
    for (const [label, value] of record.fields) {
      await dialog.getByLabel(label!, { exact: true }).fill('')
      for (const [other, expected] of record.fields.filter(
        ([other]) => other !== label,
      )) {
        await expect(dialog.getByLabel(other!, { exact: true })).toHaveValue(
          expected!,
        )
      }
      await dialog.getByLabel(label!, { exact: true }).fill(value!)
    }
    for (const [label] of record.fields)
      await dialog.getByLabel(label!, { exact: true }).fill('')
    for (const [label, value] of record.fields.toReversed())
      await dialog.getByLabel(label!, { exact: true }).fill(value!)
    await dialog
      .getByRole('button', { name: 'Replace RRset', exact: true })
      .click()
    await expect(dialog).not.toBeVisible()
    expect(submitted()?.records).toEqual([
      { content: record.content, disabled: record.type !== 'SOA' },
    ])
  })
}

for (const content of [
  '"a\\"b"',
  '"a\\\\b"',
  '"\\032value"',
  '""',
  '"  spaced  "',
]) {
  test(`TXT editor preserves ${JSON.stringify(content)} during a TTL-only change`, async ({
    page,
  }) => {
    const { dialog, submitted } = await editor(page, 'TXT', content)
    await dialog
      .getByRole('spinbutton', { name: 'TTL', exact: true })
      .fill('600')
    await dialog
      .getByRole('button', { name: 'Replace RRset', exact: true })
      .click()
    await expect(dialog).not.toBeVisible()
    expect(submitted()?.records).toEqual([{ content, disabled: true }])
  })
}

test('raw escaped TXT editing preserves escape layers and chunk boundaries', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(page, 'TXT', '"a\\"b" "two"')
  await dialog
    .getByRole('textbox', { name: 'Presentation-format content', exact: true })
    .fill('"a\\"bx" "two"')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.records).toEqual([
    { content: '"a\\"bx" "two"', disabled: true },
  ])
})
