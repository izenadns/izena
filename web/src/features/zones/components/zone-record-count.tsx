import type { Zone } from '../api'
import { useZoneRRsets } from '../hooks/use-zone-rrsets'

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
  const { zoneQuery, dnssecQuery, signing, rrsets, projectionReady } =
    useZoneRRsets(environmentId, serverId, zone)
  if (!projectionReady)
    return zoneQuery.isPending || (signing !== false && dnssecQuery.isPending)
      ? '…'
      : '—'
  return measure === 'rrsets'
    ? rrsets.length
    : rrsets.reduce((total, item) => total + item.records.length, 0)
}
