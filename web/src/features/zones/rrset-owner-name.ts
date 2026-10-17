/** Convert the editor's zone-relative owner input to PowerDNS's absolute name. */
export function ownerNameForZone(value: string, zoneName: string): string {
  const name = value.trim()
  if (!name) return ''
  if (name.endsWith('.')) return name
  const zone = zoneName.trim().replace(/\.+$/, '')
  if (name === '@') return `${zone}.`
  return zone ? `${name}.${zone}.` : `${name}.`
}

/** Absolute owner names are valid only when they identify this zone or a child. */
export function ownerNameError(
  value: string,
  zoneName: string,
): string | undefined {
  const name = value.trim().toLowerCase()
  if (!name) return 'Owner name is required.'
  if (!name.endsWith('.')) return undefined

  const zone = zoneName.trim().replace(/\.+$/, '').toLowerCase()
  if (!zone || name === `${zone}.` || name.endsWith(`.${zone}.`)) {
    return undefined
  }

  return `Absolute owner names must be inside ${zone}.`
}
