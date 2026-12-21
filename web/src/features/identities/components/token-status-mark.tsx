import { StatusMark } from '@/components/feedback/status-mark'
import type { APITokenStatus } from '@/lib/api/openapi.gen'

export const tokenStatusMarks = {
  active: { label: 'Active', tone: 'success' },
  disabled: { label: 'Disabled', tone: 'muted' },
  provisioning: { label: 'Pending setup', tone: 'warning' },
  revoking: { label: 'Revoking', tone: 'warning' },
} as const satisfies Record<APITokenStatus, object>

export function TokenStatusMark({ status }: { status: APITokenStatus }) {
  return <StatusMark {...tokenStatusMarks[status]} />
}

export function canChangeToken(status: APITokenStatus) {
  return status === 'active' || status === 'disabled'
}
