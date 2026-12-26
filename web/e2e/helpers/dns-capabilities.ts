import type {
  ServerCapabilities,
  ZoneCapabilities,
} from '../../src/lib/api/openapi.gen'

const recordTypes = [
  'A',
  'AAAA',
  'CNAME',
  'NS',
  'MX',
  'SRV',
  'TXT',
  'CAA',
  'PTR',
  'DNAME',
  'NAPTR',
  'SVCB',
  'HTTPS',
  'URI',
  'TLSA',
  'SSHFP',
]

export const serverCapabilities: ServerCapabilities = {
  provider: 'fixture-dns',
  zone_kinds: [
    {
      id: 'native',
      label: 'Native',
      fields: [
        {
          key: 'nameservers',
          label: 'Nameservers (optional)',
          required: false,
        },
      ],
    },
    {
      id: 'primary',
      label: 'Primary',
      fields: [
        {
          key: 'nameservers',
          label: 'Nameservers (optional)',
          required: false,
        },
      ],
    },
    {
      id: 'secondary',
      label: 'Secondary',
      fields: [
        {
          key: 'transfer_primaries',
          label: 'Transfer primaries (required)',
          required: true,
        },
      ],
    },
  ],
  record_types: recordTypes,
  custom_record_types: true,
  dnssec: { inspect: true, key_metadata: true, signing: 'supported' },
  actions: ['rectify', 'notify', 'axfr'],
}

export function zoneCapabilities(
  kind: 'native' | 'primary' | 'secondary',
): ZoneCapabilities {
  return {
    update_zone_kinds:
      kind === 'secondary'
        ? serverCapabilities.zone_kinds.map(({ id }) => id)
        : ['native', 'primary'],
    record_types: recordTypes,
    custom_record_types: true,
    managed_record_types: [
      'CDNSKEY',
      'CDS',
      'DS',
      'DLV',
      'DNSKEY',
      'KEY',
      'NSEC',
      'NSEC3',
      'NSEC3PARAM',
      'NXT',
      'RRSIG',
      'SIG',
      'TA',
    ],
    record_model: 'rrsets',
    delete_zone: true,
    ttl: { automatic: false, minimum: 0, maximum: 2147483647 },
    write_rrsets: kind !== 'secondary',
    view_soa: true,
    edit_soa: kind !== 'secondary',
    record_comments: true,
    record_options: [
      {
        key: 'disabled',
        label: 'Disabled',
        kind: 'boolean',
        read_only: false,
        create: { exclude_types: ['SOA'], default: { boolean: false } },
      },
    ],
    dnssec: { inspect: true, key_metadata: true, signing: 'supported' },
    actions:
      kind === 'primary'
        ? ['rectify', 'notify']
        : kind === 'secondary'
          ? ['axfr']
          : ['rectify'],
  }
}
