import { describe, expect, it } from 'vite-plus/test'
import {
  countRecordValues,
  projectZoneRRsets,
  zoneRecordRows,
} from './rrset-projection'

const stored = {
  name: 'example.test.',
  type: 'DNSKEY',
  ttl: 300,
  records: [{ content: 'existing', disabled: false }],
  comments: [],
}

describe('zone record presentation', () => {
  it('appends supplied read-only values and keeps the stored value and its TTL', () => {
    const rows = projectZoneRRsets({
      capabilities: { record_model: 'rrsets' },
      rrsets: [stored],
      published_rrsets: [
        {
          name: 'Example.Test.',
          type: 'DNSKEY',
          records: ['existing', 'published'],
        },
      ],
    })
    expect(rows).toEqual([
      stored,
      {
        name: 'Example.Test.',
        type: 'DNSKEY',
        ttl: null,
        published: true,
        records: [{ content: 'published' }],
        comments: [],
      },
    ])
    expect(countRecordValues(rows)).toBe(2)
  })

  it('keeps individual IDs and automatic TTL in the stored record export', () => {
    const rows = zoneRecordRows({
      capabilities: { record_model: 'records' },
      rrsets: [],
      records: [
        {
          id: 'opaque',
          name: 'example.test.',
          type: 'A',
          content: '192.0.2.1',
          ttl: 0,
          automatic_ttl: true,
          disabled: false,
          comments: [],
        },
      ],
    })
    expect(rows).toMatchObject([{ recordId: 'opaque', automatic_ttl: true }])
  })
})
