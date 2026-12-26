export function availableZoneKinds(kinds: string[], selected: string) {
  const values = new Set(kinds)
  // Keep a URL-selected kind visible while its zone inventory loads.
  if (selected !== 'all') values.add(selected)
  return Array.from(values)
    .sort()
    .map((value) => ({
      value,
      label: value.charAt(0).toUpperCase() + value.slice(1),
    }))
}
