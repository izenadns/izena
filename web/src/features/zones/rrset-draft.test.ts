import type { ZoneCapabilities } from '@/lib/api/openapi.gen'
import { describe, expect, it } from 'vite-plus/test'
import {
  recordContent,
  recordDraft,
  recordPayload,
  validateRecordDrafts,
} from './rrset-draft'
import { schemaFor } from './record-schemas'

describe('lossless named record drafts', () => {
  it.each([
    ['TLSA', { data: 'AABBCCDD' }, '0 0 0 AABBCCDD'],
    ['SSHFP', { fingerprint: 'AABBCCDD' }, '1 1 AABBCCDD'],
  ])(
    'submits new %s records with untouched select defaults',
    (type, content, expected) => {
      const draft = recordDraft(type)
      const completed = { ...draft, values: { ...draft.values, ...content } }

      expect(validateRecordDrafts(type, [completed])).toBeUndefined()
      expect(recordContent(type, completed)).toBe(expected)
    },
  )

  for (const [type, content] of [
    ['SRV', '10 0 443 host.example.test.'],
    ['MX', '10 mail.example.test.'],
    [
      'SOA',
      'ns.example.test. hostmaster.example.test. 1 10800 3600 604800 3600',
    ],
  ]) {
    it(`${type} can clear and restore every field without moving others`, () => {
      const original = recordDraft(type!, content!)
      expect(original.mode).toBe('structured')
      for (const field of schemaFor(type!).fields) {
        const changed = {
          ...original,
          values: { ...original.values, [field.key]: '' },
        }
        expect(validateRecordDrafts(type!, [changed])).toContain(
          `${field.label} is required`,
        )
        const restored = {
          ...changed,
          values: {
            ...changed.values,
            [field.key]: original.values[field.key]!,
          },
        }
        expect(recordContent(type!, restored)).toBe(content)
      }
    })
  }
  for (const content of [
    '"one" "two"',
    '"a\\"b"',
    '"a\\\\b"',
    '"\\032value"',
    '""',
    '"  spaced  "',
    `"${'a'.repeat(255)}" "b"`,
  ]) {
    it(`preserves TXT presentation ${JSON.stringify(content).slice(0, 30)}`, () => {
      const draft = recordDraft('TXT', content, {
        opaque: { boolean: true },
      })
      expect(
        recordPayload('TXT', [draft], {
          record_options: [
            {
              key: 'opaque',
              kind: 'boolean',
              label: 'Opaque',
              read_only: false,
            },
          ],
        } as ZoneCapabilities),
      ).toEqual([{ content, options: { opaque: { boolean: true } } }])
      expect(validateRecordDrafts('TXT', [draft])).toBeUndefined()
      if (content.includes('\\') || content.includes('" "'))
        expect(draft.mode).toBe('raw')
    })
  }
  it('permits NAPTR empty regexp and parameterless service bindings', () => {
    for (const [type, content] of [
      ['NAPTR', '100 10 "S" "SIP+D2U" "" _sip._udp.example.test.'],
      ['HTTPS', '1 .'],
      ['SVCB', '1 .'],
    ]) {
      const draft = recordDraft(type!, content!)
      expect(draft.mode).toBe('structured')
      expect(validateRecordDrafts(type!, [draft])).toBeUndefined()
      expect(recordContent(type!, draft)).toBe(content)
    }
  })
  it('preserves significant whitespace when structured quoted text is edited', () => {
    const draft = recordDraft('TXT', '"  verification  "')
    const changed = { ...draft, values: { text: '  verification  !' } }
    expect(recordContent('TXT', changed)).toBe('"  verification  !"')
  })
  it.each([
    ['MX', '65535 mail.example.test.', ['preference'], 65535],
    [
      'SRV',
      '65535 65535 65535 host.example.test.',
      ['priority', 'weight', 'port'],
      65535,
    ],
    ['CAA', '255 issue "example.test"', ['flags'], 255],
    [
      'URI',
      '65535 65535 "https://example.test/"',
      ['priority', 'weight'],
      65535,
    ],
    [
      'NAPTR',
      '65535 65535 "S" "SIP+D2U" "" _sip._udp.example.test.',
      ['order', 'preference'],
      65535,
    ],
    ['SVCB', '65535 .', ['priority'], 65535],
    ['HTTPS', '65535 .', ['priority'], 65535],
    [
      'SOA',
      'ns.example.test. hostmaster.example.test. 4294967295 4294967295 4294967295 4294967295 4294967295',
      ['serial', 'refresh', 'retry', 'expire', 'minimum'],
      4294967295,
    ],
  ] as const)(
    'enforces numeric wire bounds for %s',
    (type, content, fields, maximum) => {
      const draft = recordDraft(type, content)
      expect(validateRecordDrafts(type, [draft])).toBeUndefined()
      for (const field of fields) {
        const oversized = {
          ...draft,
          values: { ...draft.values, [field]: String(maximum + 1) },
        }
        expect(validateRecordDrafts(type, [oversized])).toMatch(/too large/)
      }
    },
  )
  it('reports mutually exclusive NAPTR substitution fields', () => {
    expect(
      validateRecordDrafts('NAPTR', [
        recordDraft('NAPTR', '100 10 "S" "SIP+D2U" "!x!y!" host.example.test.'),
      ]),
    ).toMatch(/cannot both/)
  })
})
