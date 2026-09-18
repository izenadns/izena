import { Button } from '@/components/ui/button'
import { TableActions } from '@/components/ui/table'
import type { User } from '../api'

export function UserActions({
  user,
  disablePending,
  enablePending,
  onEdit,
  onResetPassword,
  onEnable,
  onDisable,
}: {
  user: User
  disablePending: boolean
  enablePending: boolean
  onEdit: () => void
  onResetPassword?: (() => void) | undefined
  onEnable: () => void
  onDisable?: (() => void) | undefined
}) {
  return (
    <TableActions>
      {user.status !== 'deleting' && user.identity_provider === 'local' && (
        <>
          <Button size="compact" variant="outline" onClick={onEdit}>
            Edit
          </Button>
          {onResetPassword && (
            <Button size="compact" variant="outline" onClick={onResetPassword}>
              Reset password
            </Button>
          )}
        </>
      )}
      {user.status === 'disabled' ? (
        <Button
          size="compact"
          variant="outline"
          onClick={onEnable}
          disabled={enablePending}
        >
          Enable
        </Button>
      ) : user.status === 'active' && onDisable ? (
        <Button
          size="compact"
          variant="destructive"
          onClick={onDisable}
          disabled={disablePending}
        >
          Disable
        </Button>
      ) : null}
    </TableActions>
  )
}
