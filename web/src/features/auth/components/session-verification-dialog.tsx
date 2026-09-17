import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import type { useLogout } from '../hooks/use-logout'

/** Pause the page, including any portaled editor, without discarding its draft. */
export function SessionVerificationDialog({
  pending,
  logoutMutation,
  onRetry,
}: {
  pending: boolean
  logoutMutation: ReturnType<typeof useLogout>
  onRetry: () => void
}) {
  return (
    <Dialog open>
      <DialogContent size="compact" closeDisabled>
        <DialogHeader>
          <DialogTitle>Session could not be verified</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            Your work stays open. Check your session again to continue.
          </DialogDescription>
          {logoutMutation.isError ? (
            <p className="text-error" role="alert">
              Sign out could not be completed. Try again.
            </p>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button
            disabled={pending || logoutMutation.isPending}
            onClick={onRetry}
          >
            {pending ? 'Checking…' : 'Retry session check'}
          </Button>
          <Button
            variant="secondary"
            disabled={logoutMutation.isPending}
            onClick={() => logoutMutation.mutate()}
          >
            {logoutMutation.isPending ? 'Signing out…' : 'Sign out'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
