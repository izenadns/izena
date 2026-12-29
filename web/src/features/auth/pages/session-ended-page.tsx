import { product } from '@/lib/product'
import { AuthFrame, AuthPanel } from '@/features/auth/components/auth-frame'
import { Button } from '@/components/ui/button'
import { sanitizePostAuthRedirect } from '@/lib/routing/navigation'

export type SessionEndReason =
  | 'expired'
  | 'signed_out'
  | 'authentication_failed'
  | 'logout_incomplete'
  | 'logout_unconfirmed'

export function SessionEndedPage({
  reason,
  returnTo = '/',
}: {
  reason?: SessionEndReason | undefined
  returnTo?: string
}) {
  const safeReturnTo = sanitizePostAuthRedirect(returnTo)
  const title = {
    expired: 'Sign in again',
    authentication_failed: 'Sign-in failed',
    signed_out: 'Signed out',
    logout_incomplete: `Signed out of ${product.name}`,
    logout_unconfirmed: 'Sign-out unconfirmed',
  }[reason ?? 'signed_out']

  return (
    <AuthFrame>
      <AuthPanel title={title}>
        <div className="grid gap-4 p-6">
          {reason === 'logout_incomplete' && (
            <p role="alert" className="text-text text-sm">
              Dex could not end its session.
            </p>
          )}
          {reason === 'logout_unconfirmed' && (
            <p role="alert" className="text-text text-sm">
              Your {product.name} session has ended. We could not confirm
              whether your identity provider signed you out.
            </p>
          )}
          <Button asChild width="full">
            <a
              href={`/auth/login?return_to=${encodeURIComponent(safeReturnTo)}`}
            >
              {reason === 'authentication_failed'
                ? 'Try again'
                : 'Sign in again'}
            </a>
          </Button>
        </div>
      </AuthPanel>
    </AuthFrame>
  )
}
