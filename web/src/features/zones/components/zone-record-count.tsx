import type { Zone } from '../api'
import { useZone } from '../queries'
import { countRecordValues, projectZoneRRsets } from '../rrset-projection'

export function ZoneRecordCount({
  environmentId,
  serverId,
  zone,
  measure,
}: {
  environmentId: string
  serverId: string
  zone: Zone
  measure: 'rrsets' | 'records'
}) {
  const query = useZone(environmentId, serverId, zone.id)
  if (query.isPending) return '…'
  if (!query.isSuccess || query.data.record_inventory_incomplete) return '—'
  const detail = query.data
  if (measure === 'rrsets') {
    if (detail.capabilities?.record_model === 'records') return '—'
    return detail.rrset_count ?? projectZoneRRsets(detail).length
  }
  return detail.record_count ?? countRecordValues(projectZoneRRsets(detail))
}
