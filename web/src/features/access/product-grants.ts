import type { GrantCatalog } from './grant-catalog'
import { serverKind } from '@/features/servers/server-parent'
import { serverQueryOptions } from '@/features/servers/queries'
import { zoneMetadataQueryOptions } from '@/features/zones/queries'
import { ServerPicker } from '@/features/servers/components/server-picker'
import { ZonePicker } from '@/features/zones/components/zone-picker'

export const grantCatalog: GrantCatalog = {
  selection: {
    roleDetails: {
      owner: 'Create and delete zones.',
      admin:
        'Manage DNSSEC and SOA for granted zones. Environment-wide admins can also manage server connections.',
      operator: 'Read and write DNS records on existing zones.',
      viewer: 'Read zones and servers.',
    },
    kind: serverKind,
    parent: 'server',
    item: 'zone',
    help: 'Choose each zone by its name. The server name is shown when a zone exists on more than one connection.',
    ParentPicker: ServerPicker,
    ItemPicker: ZonePicker,
    parentQuery: serverQueryOptions,
    itemQuery: zoneMetadataQueryOptions,
  },
}
