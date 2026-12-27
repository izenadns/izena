import type { EnvironmentInventory } from './api/openapi.gen'

export const applicationName = 'Izena'

export const inventorySample: EnvironmentInventory = {
  refresh_pending: false,
  collected_at: '2026-12-07T19:00:00Z',
  servers: [
    {
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Bilbo primary',
      provider: 'fixture-dns',
      provider_name: 'Fixture DNS',
      test_status: 'passed',
      test_code: 'ok',
      zones_read: true,
      incomplete: false,
      zone_count: 5,
      record_count: 24,
      record_model: 'rrsets',
    },
    {
      id: '33333333-2222-4222-8222-222222222222',
      name: 'Idle edge',
      provider: 'empty-provider',
      provider_name: 'Unused DNS',
      test_status: 'passed',
      test_code: 'ok',
      zones_read: true,
      incomplete: false,
      zone_count: 0,
      record_count: 0,
      record_model: 'records',
    },
  ],
  zones: {
    complete: true,
    dnssec: { signed: 4, unsigned: 1, unknown: 0 },
    by_provider: [{ key: 'fixture-dns', count: 5 }],
    by_kind: [
      { key: 'native', count: 3 },
      { key: 'primary', count: 2 },
    ],
  },
  records: {
    complete: true,
    models: ['rrsets'],
    by_type: [
      { type: 'A', count: 14 },
      { type: 'AAAA', count: 6 },
      { type: 'TXT', count: 4 },
    ],
  },
}
