import type { Zone } from './api'
import { compareRRsetsInCanonicalOrder } from './rrset-order'

/** Render the live PowerDNS representation as a portable BIND zone file. */
export function renderBindZone(zone: Zone): string {
  const lines = [
    `; Exported by Izena from live PowerDNS state`,
    `$ORIGIN ${zone.name.endsWith('.') ? zone.name : `${zone.name}.`}`,
    '$TTL 3600',
    '',
  ]
  const rrsets = [...zone.rrsets].sort((left, right) =>
    compareRRsetsInCanonicalOrder(left, right, zone.name),
  )
  for (const rrset of rrsets) {
    for (const record of rrset.records) {
      const owner =
        rrset.name === '@' || rrset.name === zone.name ? '@' : rrset.name
      const disabled = record.disabled ? '; disabled ' : ''
      lines.push(
        `${disabled}${owner}\t${rrset.ttl}\tIN\t${rrset.type}\t${record.content}`,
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
