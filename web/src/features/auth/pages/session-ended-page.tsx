import { AuthFrame, AuthPanel } from '@/features/auth/components/auth-frame'
import { Button } from '@/components/ui/button'
import { sanitizePostAuthRedirect } from '@/lib/routing/navigation'

export type SessionEndReason =
  | 'expired'
  | 'signed_out'
  | 'authentication_failed'
  | 'logout_incomplete'

export function SessionEndedPage({
  reason,
  returnTo = '/',
}: {
  reason?: SessionEndReason | undefined
  returnTo?: string
}) {
  const safeReturnTo = sanitizePostAuthRedirect(returnTo)
  const copy =
    reason === 'expired'
      ? {
          title: 'Sign in again',
          action: 'Sign in again',
        }
      : reason === 'authentication_failed'
        ? {
            title: 'Sign-in failed',
            action: 'Try again',
          }
        : {
            title:
              reason === 'logout_incomplete'
                ? 'Signed out of Izena'
                : 'Signed out',
            action: 'Sign in again',
          }

  return (
    <AuthFrame>
      <AuthPanel title={copy.title}>
        <div className="grid gap-4 p-6">
          {reason === 'logout_incomplete' && (
            <p className="text-text text-sm">Dex could not end its session.</p>
          )}
          <Button asChild width="full">
            <a
              href={`/auth/login?return_to=${encodeURIComponent(safeReturnTo)}`}
            >
              {copy.action}
            </a>
          </Button>
        </div>
      </AuthPanel>
    </AuthFrame>
  )
}
