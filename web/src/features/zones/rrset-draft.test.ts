import type { ZoneCapabilities } from '@/lib/api/openapi.gen'
import { describe, expect, it } from 'vite-plus/test'
import {
  memberPatch,
  recordContent,
  recordDraft,
  recordPayload,
  validateRecordDrafts,
} from './rrset-draft'

describe('lossless named record drafts', () => {
  it('chooses a conditional replacement when the base makes the patch too large', () => {
    const records = Array.from({ length: 5000 }, (_, i) => ({
      content: `192.0.${i >> 8}.${i & 255}`,
      disabled: false,
      options: { enabled: { boolean: true } },
    }))
    const base = {
      name: 'www.example.test.',
      type: 'A',
      ttl: 300,
      records,
      comments: [],
    }
    const initial = records.map((r) => recordDraft('A', r.content, r.options))
    const drafts = initial.map((r) => ({
      ...r,
      values: { address: r.values.address!.replace('192.0.', '192.1.') },
    }))
    const input = { ...base, records: recordPayload('A', drafts, undefined) }
    expect(memberPatch(base, initial, drafts, input, undefined)).toBeUndefined()
  })

  it('initializes the hidden SOA serial and the first CAA tag', () => {
    expect(recordDraft('SOA').values.serial).toBe('0')
    const caa = recordDraft('CAA')
    expect(
      recordContent('CAA', {
        ...caa,
        values: { ...caa.values, flags: '0', value: 'example.test' },
      }),
    ).toBe('0 issue "example.test"')
  })

  it('requires an MX target without shifting the preference when the target changes', () => {
    const draft = recordDraft('MX', '10 mail.example.test.')
    expect(
      validateRecordDrafts('MX', [
        { ...draft, values: { ...draft.values, exchange: '' } },
      ]),
    ).toMatch(/Mail exchanger is required/)
    expect(
      recordContent('MX', {
        ...draft,
        values: { ...draft.values, exchange: 'mx.example.test.' },
      }),
    ).toBe('10 mx.example.test.')
  })

  it('preserves raw chunks and opaque options when editing a different field', () => {
    const content = '"one" "two"'
    const options = { opaque: { boolean: true } }
    const draft = recordDraft('TXT', content, options)
    expect(draft.mode).toBe('raw')
    expect(
      recordPayload('TXT', [draft], {
        record_options: [
          { key: 'opaque', kind: 'boolean', label: 'Opaque', read_only: false },
        ],
      } as ZoneCapabilities),
    ).toEqual([{ content, options }])
  })

  it('does not interpret presentation escapes as literal text', () => {
    const draft = recordDraft('TXT', '"\\032value"')
    expect(draft.mode).toBe('raw')
    expect(draft.values.content).toBe('"\\032value"')
  })

  it('permits NAPTR empty regexp and parameterless service bindings', () => {
    for (const [type, content] of [
      ['NAPTR', '100 10 "S" "SIP+D2U" "" _sip._udp.example.test.'],
      ['HTTPS', '1 .'],
      ['SVCB', '1 .'],
    ] as const) {
      const draft = recordDraft(type, content)
      expect(draft.mode).toBe('structured')
      expect(validateRecordDrafts(type, [draft])).toBeUndefined()
      expect(recordContent(type, draft)).toBe(content)
    }
  })
  it('preserves significant whitespace when structured quoted text is edited', () => {
    const draft = recordDraft('TXT', '"  verification  "')
    expect(draft.values.text).toBe('  verification  ')
    const changed = { ...draft, values: { text: draft.values.text + '!' } }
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
