import type { DNSAction } from '@/lib/api/openapi.gen'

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
