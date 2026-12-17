import type { Zone } from '../api'
import type { Server } from '@/features/servers/api'
import { useZone } from '../queries'
import { projectZoneRRsets } from '../rrset-projection'

export function useZoneRRsets(
  environmentId: string,
  serverId: string,
  zone: Pick<Zone, 'id'> | undefined,
  revision?: Server,
) {
  const zoneQuery = useZone(environmentId, serverId, zone?.id ?? '', revision)
  const detail = zoneQuery.data
  const rrsets = detail ? projectZoneRRsets(detail) : []
  const projectionReady =
    zoneQuery.isSuccess && !detail?.record_inventory_incomplete
  return { zoneQuery, rrsets, projectionReady }
}
