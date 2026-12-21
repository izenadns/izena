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
import { useLogoutAction } from '@/contexts/logout'

/** Pause the page, including any portaled editor, without discarding its draft. */
export function SessionVerificationDialog({
  checkingAccess = false,
  pending,
  onRetry,
}: {
  checkingAccess?: boolean
  pending: boolean
  onRetry: () => void
}) {
  const logoutMutation = useLogoutAction()
  return (
    <Dialog open>
      <DialogContent size="compact" closeDisabled>
        <DialogHeader>
          <DialogTitle>
            {checkingAccess
              ? 'Administrator access could not be verified'
              : 'Session could not be verified'}
          </DialogTitle>
        </DialogHeader>
        <DialogBody>
          <DialogDescription>
            Your work stays open. Check your{' '}
            {checkingAccess ? 'access' : 'session'} again to continue.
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
            {pending
              ? 'Checking…'
              : checkingAccess
                ? 'Retry access check'
                : 'Retry session check'}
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
