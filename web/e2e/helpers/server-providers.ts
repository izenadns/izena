import type { Page } from '@playwright/test'
import type { ServerProvider } from '../../src/lib/api/openapi.gen'

export const powerDNSProvider: ServerProvider = {
  id: 'powerdns-authoritative',
  name: 'PowerDNS Authoritative',
  fields: [
    {
      key: 'base_url',
      label: 'API base URL',
      input: 'url',
      required: true,
      secret: false,
      write_only: false,
      editable: false,
    },
    {
      key: 'server_id',
      label: 'Server id',
      input: 'text',
      required: true,
      secret: false,
      write_only: false,
      editable: false,
      default_value: 'localhost',
    },
    {
      key: 'api_key',
      label: 'API key',
      input: 'password',
      required: true,
      secret: true,
      write_only: true,
      editable: true,
    },
    {
      key: 'ca_bundle_pem',
      label: 'CA bundle',
      input: 'textarea',
      required: false,
      secret: false,
      write_only: true,
      editable: true,
      clear_label: 'Use system trust',
    },
  ],
}

export function mockServerProviders(page: Page) {
  return page.route('**/api/v1/server-providers', (route) =>
    route.fulfill({ json: [powerDNSProvider] }),
  )
}
