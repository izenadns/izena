import { Outlet, useMatches } from '@tanstack/react-router'
import { ApplicationPending, ApplicationError } from '@/app/route-boundaries'
import { usesAppShell } from '@/app/route-layout'
import { ToastProvider } from '@/components/feedback/toast'
import { OneTimeSecretGuardProvider } from '@/contexts/one-time-secret-guard/provider'
import { useSessionLifecycle } from '@/features/auth/hooks/use-session-lifecycle'
import { SessionVerificationDialog } from '@/features/auth/components/session-verification-dialog'
import { useSystemAdminCapability } from '@/features/auth/queries'
import { useEnvironmentContext } from '@/features/environments/hooks/use-environment-context'
import { TopBar } from './top-bar'
import { useOneTimeSecretGuard } from '@/contexts/one-time-secret-guard/use-one-time-secret-guard'

export function ApplicationLayout() {
  const appRoute = useMatches({ select: usesAppShell })
  return (
    <ToastProvider key={appRoute ? 'authenticated' : 'standalone'}>
      {appRoute ? (
        <OneTimeSecretGuardProvider>
          <AppShell />
        </OneTimeSecretGuardProvider>
      ) : (
        <Outlet />
      )}
    </ToastProvider>
  )
}

function AppShell() {
  const { visible: oneTimeSecretVisible, pending: oneTimeSecretPending } =
    useOneTimeSecretGuard()
  const holdSecretRedirect = oneTimeSecretVisible || oneTimeSecretPending
  const sessionQuery = useSessionLifecycle(
    'protected',
    undefined,
    holdSecretRedirect,
  )
  const { logoutMutation } = sessionQuery
  const catalogEnabled =
    sessionQuery.isSuccess &&
    !sessionQuery.sessionChanged &&
    !sessionQuery.data.password_change_required
  const environmentContext = useEnvironmentContext(catalogEnabled)
  const isSystemAdmin = useSystemAdminCapability({
    enabled: catalogEnabled && !logoutMutation.isPending,
    poll: true,
  })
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
  const authTransitionDeferred =
    holdSecretRedirect &&
    (sessionQuery.isError ||
      session.password_change_required ||
      sessionQuery.sessionChanged)
  if (session.password_change_required && !holdSecretRedirect)
    return <ApplicationPending standalone />
  const verificationBlocked =
    sessionQuery.revalidationUnavailable && !holdSecretRedirect
  return (
    <>
      <div
        inert={
          sessionQuery.sessionChanged ||
          verificationBlocked ||
          logoutMutation.isPending
        }
        className="bg-background text-foreground flex min-h-dvh flex-col"
      >
        {authTransitionDeferred ? (
          <p
            role="alert"
            className="border-warning bg-warning/10 text-warning border-b px-5 py-2 font-sans text-[11px]"
          >
            {sessionQuery.sessionChanged
              ? oneTimeSecretVisible
                ? 'Your session changed. Save the displayed one-time token before continuing.'
                : 'Your session changed while a token operation was in progress. Wait for it to finish before continuing.'
              : oneTimeSecretVisible
                ? 'Your session ended. Save the displayed one-time token before continuing to sign in.'
                : 'Your session ended while a token operation was in progress. Wait for it to finish before continuing to sign in.'}
          </p>
        ) : null}
        <TopBar
          session={session}
          isSystemAdmin={isSystemAdmin}
          environmentContext={environmentContext}
          logoutMutation={logoutMutation}
        />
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
            <Outlet />
          </main>
        </div>
      </div>
      {verificationBlocked ? (
        <SessionVerificationDialog
          pending={sessionQuery.isFetching}
          logoutMutation={logoutMutation}
          onRetry={() => void sessionQuery.refetch()}
        />
      ) : null}
    </>
  )
}
