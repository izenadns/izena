import { product } from '@/lib/product'
import { Outlet, useMatches } from '@tanstack/react-router'
import { ApplicationPending, ApplicationError } from '@/app/route-boundaries'
import { usesAppShell } from '@/app/route-layout'
import { LogoutContext } from '@/contexts/logout'
import { SelectedEnvironmentContext } from '@/contexts/selected-environment'
import { ToastProvider } from '@/components/feedback/toast'
import { useState } from 'react'
import {
  OneTimeSecretGuardContext,
  type OneTimeSecretPhase,
} from '@/contexts/one-time-secret-guard/context'
import { useSessionLifecycle } from '@/features/auth/hooks/use-session-lifecycle'
import { SessionVerificationDialog } from '@/features/auth/components/session-verification-dialog'
import { useIdentityNavigation } from '@/features/identities/hooks/use-identity-navigation'
import { useEnvironmentContext } from '@/features/environments/hooks/use-environment-context'
import { isUnauthorized } from '@/lib/api/errors'
import { TopBar } from './top-bar'

export function ApplicationLayout() {
  const appRoute = useMatches({ select: usesAppShell })
  return (
    <ToastProvider key={appRoute ? 'authenticated' : 'standalone'}>
      {appRoute ? <AppShell /> : <Outlet />}
    </ToastProvider>
  )
}

function AppShell() {
  const [phase, setPhase] = useState<OneTimeSecretPhase>('idle')
  const holdSecretRedirect = phase !== 'idle'
  const sessionQuery = useSessionLifecycle(
    'protected',
    undefined,
    holdSecretRedirect,
  )
  const { logoutMutation } = sessionQuery
  const accessEnabled =
    sessionQuery.isSuccess &&
    !sessionQuery.sessionChanged &&
    !sessionQuery.data.password_change_required
  const environmentContext = useEnvironmentContext(accessEnabled)
  const isSystemAdmin = useIdentityNavigation(
    accessEnabled && !logoutMutation.isPending,
  )
  if (
    (sessionQuery.sessionChanged && !holdSecretRedirect) ||
    sessionQuery.isPending
  )
    return <ApplicationPending standalone />
  if (
    sessionQuery.isError &&
    !holdSecretRedirect &&
    !logoutMutation.isPending &&
    !sessionQuery.revalidationUnavailable
  )
    return (
      <ApplicationError
        error={sessionQuery.error}
        reset={sessionQuery.refetch}
        standalone
      />
    )
  const session = sessionQuery.data
  if (!session) return <ApplicationPending standalone />
  let notice: string | undefined
  if (holdSecretRedirect) {
    if (sessionQuery.sessionChanged) notice = 'Your session changed.'
    else if (sessionQuery.isError)
      notice = isUnauthorized(sessionQuery.error)
        ? 'Your session ended.'
        : `${product.name} could not verify your session.`
    else if (session.password_change_required)
      notice = 'You need to change your password.'
  }
  if (session.password_change_required && !holdSecretRedirect)
    return <ApplicationPending standalone />
  const verificationBlocked =
    sessionQuery.revalidationUnavailable && !holdSecretRedirect
  return (
    <LogoutContext value={logoutMutation}>
      <div
        inert={
          sessionQuery.sessionChanged ||
          verificationBlocked ||
          logoutMutation.isPending
        }
        aria-hidden={verificationBlocked || undefined}
        className="bg-background text-foreground flex min-h-dvh flex-col aria-hidden:invisible"
      >
        {!notice && (
          <TopBar
            session={session}
            isSystemAdmin={isSystemAdmin}
            environmentContext={environmentContext}
          />
        )}
        <div className="flex min-h-[calc(100dvh-2.75rem)] flex-1 items-stretch">
          <main className="min-w-0 flex-1">
            {logoutMutation.isError && !verificationBlocked ? (
              <p
                className="border-error bg-error/10 text-error border-b px-5 py-2 font-sans text-[11px]"
                role="alert"
              >
                Sign out could not be completed. Try again.
              </p>
            ) : null}
            <OneTimeSecretGuardContext.Provider
              value={{ phase, notice, setPhase }}
            >
              <SelectedEnvironmentContext
                value={environmentContext.selectedEnvironmentId}
              >
                <Outlet />
              </SelectedEnvironmentContext>
            </OneTimeSecretGuardContext.Provider>
          </main>
        </div>
      </div>
      {verificationBlocked ? (
        <SessionVerificationDialog
          pending={sessionQuery.isFetching}
          onRetry={() => void sessionQuery.refetch()}
        />
      ) : null}
    </LogoutContext>
  )
}
