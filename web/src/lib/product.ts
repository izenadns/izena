import type { ProductConfig } from './product-config'

export const product: ProductConfig = {
  name: 'Izena',
  slug: 'izena',
  deletionNote: 'DNS zones stay with their providers.',
  navigation: [
    { to: '/environments/$environmentId/servers', label: 'Servers' },
    { to: '/environments/$environmentId/zones', label: 'DNS' },
  ],
  manualRetryCodes: [
    'provider_busy',
    'provider_rate_limited',
    'zone_read_busy',
  ],
  audit: {
    parentType: 'server',
    parentLabel: 'Server',
    itemLabel: 'zone',
    resourceDetails: ['rrset_name', 'record_name', 'record_id'],
    errors: {
      dns_provider_validation: 'The DNS provider rejected the request',
    },
  },
}
