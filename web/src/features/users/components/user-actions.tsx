import { Button } from '@/components/ui/button'
import { TableActions } from '@/components/ui/table'
import type { User } from '../api'

export function UserActions({
  user,
  disablePending,
  enablePending,
  deletePending,
  onEdit,
  onResetPassword,
  onEnable,
  onDisable,
  onDelete,
}: {
  user: User
  disablePending: boolean
  enablePending: boolean
  deletePending: boolean
  onEdit: () => void
  onResetPassword?: (() => void) | undefined
  onEnable: () => void
  onDisable?: (() => void) | undefined
  onDelete?: (() => void) | undefined
}) {
  return (
    <TableActions>
      {user.status !== 'deleting' && user.identity_provider === 'local' && (
        <>
          <Button
            size="compact"
            variant="outline"
            onClick={onEdit}
            disabled={deletePending}
          >
            Edit
          </Button>
          {onResetPassword && (
            <Button
              size="compact"
              variant="outline"
              onClick={onResetPassword}
              disabled={deletePending}
            >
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
          disabled={enablePending || deletePending}
        >
          Enable
        </Button>
      ) : user.status === 'active' && onDisable ? (
        <Button
          size="compact"
          variant="destructive"
          onClick={onDisable}
          disabled={disablePending || deletePending}
        >
          Disable
        </Button>
      ) : null}
      {onDelete && (
        <Button
          size="compact"
          variant="destructive"
          onClick={onDelete}
          disabled={deletePending}
        >
          Delete
        </Button>
      )}
    </TableActions>
  )
}
