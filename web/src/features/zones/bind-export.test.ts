import { describe, expect, it } from 'vite-plus/test'

import type { Zone } from './api'
import { renderBindZone } from './bind-export'

describe('renderBindZone', () => {
  it('renders live RRsets as BIND records and keeps disabled values visible', () => {
    const zone = {
      id: 'example.test.',
      name: 'example.test.',
      kind: 'primary',
      capabilities: { record_model: 'rrsets' } as NonNullable<
        Zone['capabilities']
      >,
      serial: 12,
      rrsets: [
        {
          name: 'www.example.test.',
          type: 'A',
          ttl: 300,
          records: [
            { content: '192.0.2.10', disabled: false },
            { content: '192.0.2.11', disabled: true },
          ],
          comments: [],
        },
      ],
    } satisfies Zone

    expect(renderBindZone(zone)).toContain('$ORIGIN example.test.')
    expect(renderBindZone(zone)).toContain(
      'www.example.test.\t300\tIN\tA\t192.0.2.10',
    )
    expect(renderBindZone(zone)).toContain(
      '; disabled www.example.test.\t300\tIN\tA\t192.0.2.11',
    )
    expect(renderBindZone(zone)).not.toContain('$TTL')
    expect(
      renderBindZone({ ...zone, record_inventory_incomplete: true }),
    ).toContain('; The connector reported an incomplete record inventory.')
  })
  it('keeps every line of multiline comments inside BIND comments', () => {
    const exported = renderBindZone({
      id: 'example.test.',
      name: 'example.test.',
      kind: 'native',
      capabilities: { record_model: 'rrsets' } as NonNullable<
        Zone['capabilities']
      >,
      rrsets: [
        {
          name: 'example.test.',
          type: 'TXT',
          ttl: 300,
          records: [{ content: '"safe"', disabled: false }],
          comments: [
            {
              content: 'first\r\n$ORIGIN other.test.\nlast\rline',
              account: '',
              modified_at: '2026-01-01T00:00:00Z',
            },
          ],
        },
      ],
    })
    expect(exported).toContain(
      '; first\n; $ORIGIN other.test.\n; last\n; line\n',
    )
    expect(exported.split('\n')).not.toContain('$ORIGIN other.test.')
  })

  it('keeps individual record targets absolute and automatic TTLs explicit', () => {
    const record = {
      name: 'example.test.',
      ttl: 300,
      disabled: false,
      comments: [],
    }
    const exported = renderBindZone({
      id: 'zone',
      name: 'example.test.',
      kind: 'full',
      capabilities: { record_model: 'records' } as NonNullable<
        Zone['capabilities']
      >,
      rrsets: [],
      records: [
        { ...record, id: 'mx', type: 'MX', content: '10 mail.other.test.' },
        {
          ...record,
          id: 'srv',
          type: 'SRV',
          content: '10 5 5223 example.net.',
        },
        {
          ...record,
          id: 'svcb',
          type: 'SVCB',
          content: '1 target.test. alpn="h2,h3"',
        },
        {
          ...record,
          id: 'naptr',
          type: 'NAPTR',
          content: '10 5 "U" "E2U+sip" "a b" sip.other.test.',
        },
        {
          ...record,
          id: 'automatic',
          type: 'A',
          content: '192.0.2.1',
          ttl: 0,
          automatic_ttl: true,
        },
        {
          ...record,
          id: 'effective',
          type: 'A',
          content: '192.0.2.2',
          ttl: 120,
          automatic_ttl: true,
        },
      ],
      published_rrsets: [
        {
          name: record.name,
          type: 'NS',
          ttl: 86400,
          records: ['ns.other.test.'],
        },
        { name: record.name, type: 'DNSKEY', records: ['257 3 13 key'] },
      ],
    })
    expect(exported).toContain('@\t300\tIN\tMX\t10 mail.other.test.')
    expect(exported).toContain('@\t300\tIN\tSRV\t10 5 5223 example.net.')
    expect(exported).toContain('@\t300\tIN\tSVCB\t1 target.test. alpn="h2,h3"')
    expect(exported).toContain(
      '@\t300\tIN\tNAPTR\t10 5 "U" "E2U+sip" "a b" sip.other.test.',
    )
    expect(exported).toContain('; automatic TTL @\tIN\tA\t192.0.2.1')
    expect(exported).toContain(
      '@\t120\tIN\tA\t192.0.2.2\t; automatic TTL as reported',
    )
    expect(exported).toContain('@\t86400\tIN\tNS\tns.other.test.')
    expect(exported).toContain('; unknown TTL @\tIN\tDNSKEY\t257 3 13 key')
    expect(exported).not.toContain('$TTL')
  })
})
