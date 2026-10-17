import type { DNSSEC } from '@/features/dnssec/api'
import type { RRset, Zone } from './api'

export type ProjectedRRset =
  | RRset
  | (Omit<RRset, 'ttl'> & {
      ttl: null
      syntheticDnssec: true
    })

/** Signed counts require a reported key catalog; an explicit empty catalog is complete. */
export function zoneRRsetProjectionReady(
  signing: boolean | null | undefined,
  dnssec?: DNSSEC,
): boolean {
  return signing === false || (signing === true && Array.isArray(dnssec?.keys))
}

/** Read-time presentation of stored RRsets and published PowerDNS key metadata. */
export function projectZoneRRsets(
  zone: Pick<Zone, 'name' | 'rrsets'>,
  dnssec?: DNSSEC,
): ProjectedRRset[] {
  const rrsets: ProjectedRRset[] = [...zone.rrsets]
  if (!dnssec?.enabled) return rrsets
  const hasApexType = (type: string) =>
    zone.rrsets.some(
      (rrset) =>
        rrset.type.toUpperCase() === type &&
        rrset.name.toLowerCase() === zone.name.toLowerCase(),
    )
  const publishedKeys = (dnssec.keys ?? []).filter((key) => key.published)
  if (!hasApexType('DNSKEY')) {
    const records = publishedKeys.map((key) => ({
      content: key.dnskey,
      disabled: false,
    }))
    if (records.length)
      rrsets.push({
        name: zone.name,
        type: 'DNSKEY',
        ttl: null,
        records,
        comments: [],
        syntheticDnssec: true,
      })
  }
  if (!hasApexType('DS')) {
    const records = publishedKeys.flatMap((key) =>
      (key.ds ?? []).map((content) => ({ content, disabled: false })),
    )
    if (records.length)
      rrsets.push({
        name: zone.name,
        type: 'DS',
        ttl: null,
        records,
        comments: [],
        syntheticDnssec: true,
      })
  }
  return rrsets
}
