import type { Zone } from './api'

export function availableZoneKinds(zones: Zone[], selected: string) {
  const values = new Set(zones.map(({ kind }) => kind))
  // Keep a URL-selected kind visible while its zone inventory loads.
  if (selected !== 'all') values.add(selected)
  return Array.from(values)
    .sort()
    .map((value) => ({
      value,
      label: value.charAt(0).toUpperCase() + value.slice(1),
    }))
}
