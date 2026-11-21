import type { Zone } from './api'
import { projectZoneRRsets } from './rrset-projection'
import { compareRRsetsInCanonicalOrder } from './rrset-order'

/** Export connector-supplied DNS records in BIND presentation format. */
export function renderBindZone(zone: Zone): string {
  const lines = [
    `; Exported by Izena from live DNS state`,
    '; Includes stored records and published records reported by the connector.',
    '; Provider settings and other generated records may be absent.',
    ...(zone.record_inventory_incomplete
      ? ['; The connector reported an incomplete record inventory.']
      : []),
    `$ORIGIN ${zone.name.endsWith('.') ? zone.name : `${zone.name}.`}`,
    '',
  ]
  const rrsets = projectZoneRRsets(zone).sort((left, right) =>
    compareRRsetsInCanonicalOrder(left, right, zone.name),
  )
  for (const rrset of rrsets) {
    for (const record of rrset.records) {
      const owner =
        rrset.name === '@' || rrset.name === zone.name ? '@' : rrset.name
      const automatic = rrset.automatic_ttl === true
      const ttl = automatic && rrset.ttl === 0 ? null : rrset.ttl
      const annotations = [
        record.disabled ? 'disabled' : '',
        ttl === null ? (automatic ? 'automatic TTL' : 'unknown TTL') : '',
      ].filter(Boolean)
      const prefix = annotations.length ? `; ${annotations.join(', ')} ` : ''
      const effective =
        automatic && ttl !== null ? '\t; automatic TTL as reported' : ''
      lines.push(
        `${prefix}${owner}\t${ttl === null ? '' : `${ttl}\t`}IN\t${rrset.type}\t${record.content}${effective}`,
      )
    }
    for (const comment of rrset.comments)
      for (const line of comment.content.split(/\r\n|[\r\n]/))
        lines.push(`; ${line}`)
  }
  return `${lines.join('\n')}\n`
}

export function downloadBindZone(zone: Zone): void {
  const blob = new Blob([renderBindZone(zone)], {
    type: 'text/plain;charset=utf-8',
  })
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = `${zone.name.replace(/[^a-z0-9.-]/gi, '_')}.zone`
  anchor.click()
  URL.revokeObjectURL(url)
}
