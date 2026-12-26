import type { RRsetRecordInput } from '../src/lib/api/openapi.gen'
import { expect, test } from '@playwright/test'
import { environmentId, mockApplicationReads } from './helpers/application'
import { mockDNSReads, nativeZone, primaryServer } from './helpers/dns'
import { mockEnvironmentCatalog } from './helpers/environment-catalog'

const zoneId = nativeZone.id
const zonePath = `/api/v1/environments/${environmentId}/servers/${primaryServer.id}/zones/${zoneId}`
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
        records: RRsetRecordInput[]
        comments: typeof originalComments
      }
    | undefined
  const zone = {
    ...nativeZone,
    rrsets: [
      {
        resource_version: 'B'.repeat(43),
        name: type === 'SOA' ? zoneId : owner,
        type,
        ttl: 300,
        records: [
          {
            content,
            disabled: type !== 'SOA',
            ...(type === 'SOA'
              ? {}
              : { options: { disabled: { boolean: true } } }),
          },
        ],
        comments: type === 'SOA' ? [] : comments,
      },
    ],
  }
  await mockApplicationReads(page, true)
  await mockDNSReads(page)
  await mockEnvironmentCatalog(page, [
    { id: environmentId, name: 'Alpha', role: 'owner' },
  ])
  await page.route(`**${zonePath}`, (route) => route.fulfill({ json: zone }))
  await page.route(`**${zonePath}/rrsets`, (route) => {
    expect(route.request().headers()['izena-expected-version']).toBe(
      mode === 'create' ? 'create.' + 'A'.repeat(43) : 'B'.repeat(43),
    )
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

for (const timing of ['already present', 'created while editing']) {
  test(`new RRset preserves an existing RRset ${timing}`, async ({ page }) => {
    const { dialog, submitted } = await editor(
      page,
      'A',
      '192.0.2.10',
      'create',
    )
    const duplicateOwner = timing === 'already present' ? 'SERVICE' : '@'
    let conflicts = 0
    if (timing === 'created while editing') {
      await page.route(`**${zonePath}/rrsets`, (route) => {
        conflicts++
        expect(route.request().headers()['izena-expected-version']).toBe(
          'create.' + 'A'.repeat(43),
        )
        return route.fulfill({
          status: 412,
          json: {
            title: 'Precondition Failed',
            status: 412,
            code: 'dns_version_mismatch',
            detail: 'The record or connection changed.',
            errors: [],
          },
        })
      })
      await page.route(`**${zonePath}`, (route) =>
        route.fulfill({
          json: {
            ...nativeZone,
            rrsets: [
              {
                resource_version: 'C'.repeat(43),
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
    }
    await dialog.getByLabel('Owner name', { exact: true }).fill(duplicateOwner)
    const contentField = dialog.getByLabel('IPv4 address', { exact: true })
    await contentField.fill('192.0.2.99')
    await dialog
      .getByRole('button', { name: 'Create RRset', exact: true })
      .click()
    await expect(dialog.getByRole('alert')).toContainText(
      timing === 'already present'
        ? 'This RRset already exists. Edit it instead.'
        : 'The record or connection changed.',
    )
    await expect(contentField).toHaveValue('192.0.2.99')
    if (timing === 'created while editing') {
      await expect(
        dialog.getByRole('region', { name: 'Current DNS data' }),
      ).toContainText('192.0.2.11')
      await page.keyboard.press('Escape')
      await page.getByRole('button', { name: 'Edit', exact: true }).click()
      await expect(contentField).toHaveValue('192.0.2.11')
      expect(conflicts).toBe(1)
    } else {
      expect(submitted()).toBeUndefined()
    }
  })
}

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
    await expect(
      page.getByRole('option', { name: /^(Other|DNSKEY|DS|SOA)/ }),
    ).toHaveCount(0)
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
      { content: record.expected, options: { disabled: { boolean: false } } },
    ])
  })
}

test('new RRset locks its draft during conditional creation', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(page, 'A', '192.0.2.10', 'create')
  await dialog.getByLabel('Owner name', { exact: true }).fill('unused')
  await dialog.getByLabel('IPv4 address', { exact: true }).fill('192.0.2.99')
  let releaseWrite!: () => void
  let startWrite!: () => void
  const writing = new Promise<void>((resolve) => {
    startWrite = resolve
  })
  const released = new Promise<void>((resolve) => {
    releaseWrite = resolve
  })
  await page.route(`**${zonePath}/rrsets`, async (route) => {
    startWrite()
    await released
    await route.fallback()
  })
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await writing
  try {
    const busy = dialog.getByRole('button', { name: 'Saving…' })
    await expect(busy).toBeDisabled()
    await expect(busy).toHaveAttribute('aria-busy', 'true')
    await expect(busy).toHaveCSS('cursor', 'wait')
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
    releaseWrite()
  }
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.name).toBe('unused.example.test.')
})

test('new RRset keeps its draft when the provider is busy and can retry', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(page, 'A', '192.0.2.10', 'create')
  await dialog.getByLabel('Owner name', { exact: true }).fill('@')
  await dialog.getByLabel('IPv4 address', { exact: true }).fill('192.0.2.99')
  let attempts = 0
  await page.route(`**${zonePath}/rrsets`, (route) => {
    attempts++
    expect(route.request().headers()['izena-expected-version']).toBe(
      'create.' + 'A'.repeat(43),
    )
    if (attempts > 1) return route.fallback()
    return route.fulfill({
      status: 503,
      json: {
        title: 'Unavailable',
        code: 'provider_busy',
        status: 503,
        detail: 'The provider request was deferred.',
        errors: [],
      },
    })
  })
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await expect(dialog.getByRole('alert')).toContainText(
    'The provider request was deferred.',
  )
  await expect(dialog.getByRole('alert')).not.toContainText(
    'may have taken effect',
  )
  expect(attempts).toBe(1)
  await dialog
    .getByRole('button', { name: 'Create RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(attempts).toBe(2)
  expect(submitted()?.records).toEqual([
    { content: '192.0.2.99', options: { disabled: { boolean: false } } },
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
    {
      content: '12 0 65535 host.example.test.',
      options: { disabled: { boolean: true } },
    },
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
    { content: '"one" "two"', options: { disabled: { boolean: true } } },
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
    {
      content: '10 0 443 host.example.test.',
      options: { disabled: { boolean: true } },
    },
    {
      content: '20 0 8443 other.example.test.',
      options: { disabled: { boolean: false } },
    },
  ])
})

test('the SOA editor keeps the serial and owner when changing a timing field', async ({
  page,
}) => {
  const { dialog, submitted } = await editor(
    page,
    'SOA',
    'ns.example.test. hostmaster.example.test. 1 10800 3600 604800 3600',
  )
  await expect(dialog.getByLabel('Serial', { exact: true })).toHaveCount(0)
  await expect(dialog.getByRole('checkbox')).toHaveCount(0)
  await expect(
    dialog.getByRole('button', { name: '+ comment', exact: true }),
  ).toHaveCount(0)
  await expect(dialog.getByLabel('Owner name', { exact: true })).toHaveValue(
    '@',
  )
  await dialog.getByLabel('Retry', { exact: true }).fill('7200')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()).toMatchObject({
    name: zoneId,
    type: 'SOA',
    records: [
      {
        content:
          'ns.example.test. hostmaster.example.test. 1 10800 7200 604800 3600',
      },
    ],
  })
  expect(submitted()?.records[0]?.options).toBeUndefined()
})

test('TXT editor preserves empty text and disabled state during a TTL-only change', async ({
  page,
}) => {
  const content = '""'
  const { dialog, submitted } = await editor(page, 'TXT', content)
  await expect(dialog.getByRole('textbox', { name: 'Text value' })).toHaveValue(
    '',
  )
  await dialog.getByRole('spinbutton', { name: 'TTL', exact: true }).fill('600')
  await dialog
    .getByRole('button', { name: 'Replace RRset', exact: true })
    .click()
  await expect(dialog).not.toBeVisible()
  expect(submitted()?.records).toEqual([
    { content, options: { disabled: { boolean: true } } },
  ])
})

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
    { content: '"a\\"bx" "two"', options: { disabled: { boolean: true } } },
  ])
})
