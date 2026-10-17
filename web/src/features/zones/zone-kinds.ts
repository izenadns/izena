export const zoneKindOptions = [
  { value: 'native', label: 'Native' },
  { value: 'primary', label: 'Primary' },
  { value: 'secondary', label: 'Secondary' },
] as const

export type ZoneKind = (typeof zoneKindOptions)[number]['value']
