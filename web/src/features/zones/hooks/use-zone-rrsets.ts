import { useDNSSEC } from '@/features/dnssec/queries'
import type { Zone } from '../api'
import { useZone } from '../queries'
import {
  projectZoneRRsets,
  zoneRRsetProjectionReady,
} from '../rrset-projection'

/** Counts need keys for signed or unknown zones. The inspector also reads
 * metadata for its selected unsigned zone. */
export function useZoneRRsets(
  environmentId: string,
  serverId: string,
  zone: Zone | undefined,
  { inspectDNSSEC = false }: { inspectDNSSEC?: boolean } = {},
) {
  const zoneQuery = useZone(environmentId, serverId, zone?.id ?? '')
  const reportedSigning = (zoneQuery.data ?? zone)?.dnssec
  const readSigning = inspectDNSSEC || reportedSigning !== false
  const dnssecQuery = useDNSSEC(environmentId, serverId, zone?.id ?? '', {
    enabled: readSigning,
  })
  const metadata =
    readSigning && dnssecQuery.isSuccess ? dnssecQuery.data : undefined
  const signing = readSigning ? metadata?.enabled : reportedSigning
  const rrsets = projectZoneRRsets(
    {
      name: zoneQuery.data?.name ?? zone?.name ?? '',
      rrsets: zoneQuery.data?.rrsets ?? [],
    },
    metadata,
  )
  const projectionReady =
    zoneQuery.isSuccess && zoneRRsetProjectionReady(signing, metadata)
  return { zoneQuery, dnssecQuery, signing, rrsets, projectionReady }
}
