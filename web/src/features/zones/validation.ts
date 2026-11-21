import type { ZoneCreationField } from '@/lib/api/openapi.gen'

export function parseZoneSetting(value: string): string[] {
  return value.split(/[\s,]+/).filter(Boolean)
}

export function validateZoneSetting(field: ZoneCreationField, value: string) {
  const entries = parseZoneSetting(value)
  if (field.required && entries.length === 0) return 'Enter at least one value.'
  if (entries.length > 32) return 'Enter no more than 32 values.'
  if (entries.some((entry) => entry.length > 255))
    return 'Each value must be at most 255 characters.'
  return undefined
}
