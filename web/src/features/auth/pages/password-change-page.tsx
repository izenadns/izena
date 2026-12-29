import { product } from '@/lib/product'
import { LogoutContext } from '@/contexts/logout'
import { Button } from '@/components/ui/button'
import {
  AuthFrame,
  AuthPanel,
  AuthProgress,
} from '@/features/auth/components/auth-frame'
import { PasswordChangeForm } from '@/features/auth/components/password-change-form'
import { SessionVerificationDialog } from '@/features/auth/components/session-verification-dialog'
import { useSessionLifecycle } from '@/features/auth/hooks/use-session-lifecycle'
import { isUnauthorized } from '@/lib/api/errors'
import { sanitizePostAuthRedirect } from '@/lib/routing/navigation'

export function PasswordChangePage({ returnTo = '/' }: { returnTo?: string }) {
  const safeReturnTo = sanitizePostAuthRedirect(returnTo)
  const sessionQuery = useSessionLifecycle('password-change', safeReturnTo)
  const { logoutMutation } = sessionQuery

  if (sessionQuery.sessionChanged || sessionQuery.isPending) {
    return (
      <AuthFrame>
        <AuthProgress label="Loading session…" />
      </AuthFrame>
    )
  }

  if (logoutMutation.isPending && !sessionQuery.revalidationUnavailable) {
    return (
      <AuthFrame>
        <AuthProgress label="Signing out…" />
      </AuthFrame>
    )
  }

  if (sessionQuery.isError && isUnauthorized(sessionQuery.error)) {
    return (
      <AuthFrame>
        <AuthPanel title="Sign in again">
          <div className="p-6">
            <Button asChild width="full">
              <a
                href={`/auth/login?return_to=${encodeURIComponent(safeReturnTo)}`}
              >
                Sign in again
              </a>
            </Button>
          </div>
        </AuthPanel>
      </AuthFrame>
    )
  }

  if (sessionQuery.isError && !sessionQuery.revalidationUnavailable) {
    return (
      <AuthFrame>
        <AuthPanel
          title="Service unavailable"
          intro={`${product.name} could not verify your session`}
        >
          <div className="p-6">
            <Button
              width="full"
              type="button"
              onClick={() => {
                void sessionQuery.refetch()
              }}
            >
              Try again
            </Button>
          </div>
        </AuthPanel>
      </AuthFrame>
    )
  }

  if (sessionQuery.data?.identity_provider !== 'local') {
    return (
      <AuthFrame>
        <AuthPanel title="Password managed externally">
          <div className="p-6">
            <Button asChild width="full">
              <a href={safeReturnTo}>Return to {product.name}</a>
            </Button>
          </div>
        </AuthPanel>
      </AuthFrame>
    )
  }

  return (
    <LogoutContext value={logoutMutation}>
      <div inert={sessionQuery.revalidationUnavailable}>
        <PasswordChangeForm
          returnTo={safeReturnTo}
          passwordPolicy={sessionQuery.data.password_policy}
        />
      </div>
      {sessionQuery.revalidationUnavailable ? (
        <SessionVerificationDialog
          pending={sessionQuery.isFetching}
          onRetry={() => void sessionQuery.refetch()}
        />
      ) : null}
    </LogoutContext>
  )
}
