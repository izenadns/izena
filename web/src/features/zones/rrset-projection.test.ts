import { describe, expect, it } from 'vite-plus/test'
import sharedVectors from '../../../../internal/server/testdata/zone_projection_cases.json'
import { projectZoneRRsets, zoneRecordRows } from './rrset-projection'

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

  it('matches the shared backend ProjectZoneCounts vectors across record models', () => {
    for (const vector of sharedVectors) {
      const projected = projectZoneRRsets({
        capabilities: {
          record_model: vector.record_model as 'rrsets' | 'records',
        },
        rrsets: vector.rrsets.map((rrset) => ({
          ...rrset,
          comments: [],
        })),
        records: vector.records.map((rec) => ({
          ...rec,
          disabled: false,
          comments: [],
        })),
        published_rrsets: vector.published_rrsets,
      })

      expect(projected.length, vector.name).toBe(
        vector.want_rrset_count ?? vector.want_record_count,
      )
      expect(projected.flatMap((row) => row.records).length, vector.name).toBe(
        vector.want_record_count,
      )
      const byType: Record<string, number> = {}
      for (const row of projected) {
        const typ = row.type.trim().toUpperCase() || 'unknown'
        byType[typ] = (byType[typ] ?? 0) + row.records.length
      }
      expect(byType, vector.name).toEqual(vector.want_records_by_type)
    }
  })
})
