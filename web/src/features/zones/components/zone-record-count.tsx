import type { Zone } from '../api'
import { useZoneRRsets } from '../hooks/use-zone-rrsets'
import { countRecordValues } from '../rrset-projection'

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
  const { zoneQuery, rrsets, projectionReady } = useZoneRRsets(
    environmentId,
    serverId,
    zone,
  )
  if (!projectionReady) return zoneQuery.isPending ? '…' : '—'
  if (
    measure === 'rrsets' &&
    zoneQuery.data?.capabilities?.record_model === 'records'
  )
    return '—'
  return measure === 'rrsets' ? rrsets.length : countRecordValues(rrsets)
}
