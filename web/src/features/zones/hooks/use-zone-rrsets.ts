import type { Zone } from '../api'
import { useZone } from '../queries'
import { projectZoneRRsets } from '../rrset-projection'

export function useZoneRRsets(
  environmentId: string,
  serverId: string,
  zone: Pick<Zone, 'id'> | undefined,
) {
  const zoneQuery = useZone(environmentId, serverId, zone?.id ?? '')
  const detail = zoneQuery.data
  const rrsets = detail ? projectZoneRRsets(detail) : []
  const projectionReady =
    zoneQuery.isSuccess && !detail?.record_inventory_incomplete
  return { zoneQuery, rrsets, projectionReady }
}
