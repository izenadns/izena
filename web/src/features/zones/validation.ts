import type { Zone } from './api'

export function validateZoneNameservers(
  kind: Zone['kind'],
  nameservers: string,
): string | undefined {
  if (kind === 'secondary' && !nameservers.trim()) {
    return 'Enter at least one master address for a secondary zone.'
  }
  return undefined
}
