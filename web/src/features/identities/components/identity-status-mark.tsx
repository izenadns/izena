import { StatusMark } from '@/components/feedback/status-mark'
import type { User } from '@/features/users/api'

export function IdentityStatusMark({
  status,
  mustChangePassword,
}: {
  status: User['status']
  mustChangePassword?: boolean
}) {
  if (status === 'deleting')
    return <StatusMark label="Deleting" tone="warning" />
  if (status === 'disabled') return <StatusMark label="Disabled" tone="muted" />
  if (mustChangePassword)
    return <StatusMark label="Password change required" tone="warning" />
  return <StatusMark label="Active" tone="success" />
}
