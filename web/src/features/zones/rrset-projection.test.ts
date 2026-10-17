import { describe, expect, it } from 'vite-plus/test'
import type { DNSSEC } from '@/features/dnssec/api'
import { projectZoneRRsets, zoneRRsetProjectionReady } from './rrset-projection'
import type { RRset } from './api'

const rrset = (type: string, name = 'example.test.'): RRset => ({
  name,
  type,
  ttl: 300,
  records: [{ content: 'stored', disabled: false }],
  comments: [],
})
const dnssec = {
  enabled: true,
  keys: [
    {
      id: 1,
      key_type: 'csk',
      active: true,
      published: true,
      key_tag: 1,
      dnskey: '257 3 13 KEY',
      ds: ['1 13 2 DIGEST', '1 13 4 DIGEST'],
    },
    {
      id: 2,
      key_type: 'csk',
      active: false,
      published: false,
      key_tag: 2,
      dnskey: 'retired',
      ds: ['retired'],
    },
  ],
} satisfies DNSSEC
describe('projectZoneRRsets', () => {
  it.each([
    { signing: false, metadata: undefined, complete: true },
    { signing: true, metadata: undefined, complete: false },
    { signing: true, metadata: { enabled: true }, complete: false },
    { signing: true, metadata: { enabled: true, keys: [] }, complete: true },
    { signing: undefined, metadata: undefined, complete: false },
  ])(
    'recognizes complete metadata for $signing with $metadata',
    ({ signing, metadata, complete }) => {
      expect(zoneRRsetProjectionReady(signing, metadata)).toBe(complete)
    },
  )
  it('includes published key values in both RRset and record totals without mutating source data', () => {
    const zone = { name: 'example.test.', rrsets: [rrset('SOA'), rrset('NS')] }
    const result = projectZoneRRsets(zone, dnssec)
    expect(result).toHaveLength(4)
    expect(result.reduce((total, item) => total + item.records.length, 0)).toBe(
      5,
    )
    expect(result.filter((item) => item.ttl === null)).toHaveLength(2)
    expect(JSON.stringify(result)).not.toContain('retired')
    expect(zone.rrsets).toHaveLength(2)
  })
  it('retains existing apex managed RRsets without duplication and preserves child delegation rows', () => {
    const existing = [
      rrset('dnskey', 'EXAMPLE.TEST.'),
      rrset('DS'),
      rrset('DS', 'child.example.test.'),
    ]
    expect(
      projectZoneRRsets({ name: 'example.test.', rrsets: existing }, dnssec),
    ).toEqual(existing)
    expect(
      projectZoneRRsets(
        { name: 'example.test.', rrsets: [rrset('DS', 'child.example.test.')] },
        dnssec,
      ),
    ).toHaveLength(3)
  })
  it('does not synthesize key rows when signing is disabled or unavailable', () => {
    const zone = { name: 'example.test.', rrsets: [rrset('A')] }
    expect(projectZoneRRsets(zone)).toEqual(zone.rrsets)
    expect(projectZoneRRsets(zone, { ...dnssec, enabled: false })).toEqual(
      zone.rrsets,
    )
  })
})
