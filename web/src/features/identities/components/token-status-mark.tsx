import { StatusMark } from '@/components/feedback/status-mark'
import type { APITokenStatus } from '@/lib/api/openapi.gen'

const statusMarks = {
  provisioning: { label: 'Pending setup', tone: 'warning' },
  active: { label: 'Active', tone: 'success' },
  disabled: { label: 'Disabled', tone: 'muted' },
  revoking: { label: 'Revoking', tone: 'warning' },
} as const satisfies Record<APITokenStatus, object>

export function TokenStatusMark({ status }: { status: APITokenStatus }) {
  return <StatusMark {...statusMarks[status]} />
}

export function canChangeToken(status: APITokenStatus) {
  return status === 'active' || status === 'disabled'
}
