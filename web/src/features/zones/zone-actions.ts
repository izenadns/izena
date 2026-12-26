import type { DNSAction } from '@/lib/api/openapi.gen'
import type { Zone } from './api'

export function zonePermissions(
  zone: Zone | undefined,
  ownsEnvironment: boolean,
) {
  const role = zone?.role
  const canManage = role === 'owner' || role === 'admin'
  return {
    canOperate: canManage || role === 'operator',
    canManage,
    canDelete:
      ownsEnvironment &&
      role === 'owner' &&
      zone?.capabilities?.delete_zone === true,
  }
}

export const zoneActionItems: readonly { id: DNSAction; label: string }[] = [
  { id: 'rectify', label: 'Rectify zone' },
  { id: 'notify', label: 'Notify servers' },
  { id: 'axfr', label: 'Request AXFR' },
]

export const zoneActionConfirmLabels: Record<DNSAction, string> = {
  rectify: 'Rectify zone',
  notify: 'Send NOTIFY',
  axfr: 'Request AXFR',
}
