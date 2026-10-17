import { describe, expect, it } from 'vite-plus/test'

import { blankRecord, parseRecord, serializeRecord } from './record-schemas'

describe('type-aware RRset records', () => {
  it('preserves CAA tag and explicit SOA serial defaults', () => {
    expect(blankRecord('CAA').tag).toBe('issue')
    expect(blankRecord('SOA').serial).toBe('0')
  })

  it('round-trips an A record', () => {
    const parsed = parseRecord('A', '192.0.2.10')
    expect(parsed).toEqual({ address: '192.0.2.10' })
    expect(serializeRecord('A', parsed)).toBe('192.0.2.10')
  })

  it('keeps quoted TXT values as one friendly field', () => {
    const parsed = parseRecord('TXT', '"verification=hello world"')
    expect(parsed.text).toBe('verification=hello world')
    expect(serializeRecord('TXT', parsed)).toBe('"verification=hello world"')
  })

  it('exposes the SOA fields used by the inspector', () => {
    const parsed = parseRecord(
      'SOA',
      'ns1.example.test. hostmaster.example.test. 2026091501 10800 3600 604800 3600',
    )
    expect(parsed).toMatchObject({
      mname: 'ns1.example.test.',
      refresh: '10800',
      minimum: '3600',
    })
  })
})
