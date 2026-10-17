export function rrsetOwnerDisplay(
  ownerName: string,
  zoneName: string,
): { name: string; zone: string } {
  if (ownerName === '@') return { name: '@', zone: '' }

  const owner = ownerName.trim().replace(/\.+$/, '')
  const zone = zoneName.trim().replace(/\.+$/, '')
  if (owner.toLowerCase() === zone.toLowerCase()) {
    return { name: '@', zone: '' }
  }

  const suffix = `.${zone}`
  if (zone && owner.toLowerCase().endsWith(suffix.toLowerCase())) {
    return {
      name: owner.slice(0, -suffix.length),
      zone: `${suffix}.`,
    }
  }

  return { name: ownerName, zone: '' }
}
