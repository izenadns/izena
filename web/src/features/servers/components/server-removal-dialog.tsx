import { useState } from 'react'
import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { isApiError } from '@/lib/api/errors'
import type { Server } from '../api'
import { serverCleanupPending, useDeleteServer } from '../queries'

export type ServerRemoval = {
  server: Pick<Server, 'id' | 'name' | 'environment_id'>
  environmentName: string
  onRetired: () => void
}

// A committed retirement removes the row from the catalog. Keep any cleanup
// retry bound to the original registration independently of live selection.
export function ServerRemovalDialog({
  server,
  environmentName,
  onRetired,
  onClose,
}: ServerRemoval & { onClose: () => void }) {
  const remove = useDeleteServer()
  const [retired, setRetired] = useState(false)
  const confirm = async () => {
    try {
      await remove.mutateAsync({
        environmentId: server.environment_id,
        serverId: server.id,
      })
      if (!retired) onRetired()
      onClose()
    } catch (error) {
      if (serverCleanupPending(error)) {
        if (!retired) onRetired()
        setRetired(true)
      }
    }
  }
  return (
    <ConfirmDialog
      open
      onOpenChange={(open) => {
        if (!open && !remove.isPending) onClose()
      }}
      title={retired ? 'Server retired' : 'Remove server?'}
      content={
        <span className="[overflow-wrap:anywhere]">
          {retired
            ? `${server.name} has been removed from ${environmentName}. Grant cleanup is pending. Retry to finish removing the grants.`
            : `This removes ${server.name} from ${environmentName}, including its management endpoints, stored credentials and transfer addresses. DNS zones are untouched.`}
        </span>
      }
      variant={retired ? 'default' : 'destructive'}
      confirmLabel={retired ? 'Retry cleanup' : 'Remove server'}
      pendingLabel={retired ? 'Cleaning up…' : 'Removing…'}
      pending={remove.isPending}
      error={
        remove.isError && !serverCleanupPending(remove.error)
          ? isApiError(remove.error)
            ? remove.error.message
            : 'Refresh the server list and try again.'
          : undefined
      }
      onConfirm={confirm}
    />
  )
}
