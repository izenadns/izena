import { product } from '@/lib/product'
import type { ReactNode } from 'react'
import { Link, useMatches, useRouter } from '@tanstack/react-router'
import { usesAppShell } from '@/app/route-layout'
import { AuthFrame, AuthPanel } from '@/features/auth/components/auth-frame'
import { Button } from '@/components/ui/button'
import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { LoadingState } from '@/components/feedback/loading-state'
import {
  AuthErrorPage,
  type AuthErrorPageProps,
} from '@/features/auth/components/auth-error-page'
import { AuthLoadingState } from '@/features/auth/components/auth-loading-state'
import { useDocumentTitle } from '@/hooks/use-document-title'
import { isApiError } from '@/lib/api/errors'

// Child route boundaries render inside the shell's main landmark.
function useShellMounted() {
  return useMatches({
    select: (matches) =>
      usesAppShell(matches) && matches[0]?.status === 'success',
  })
}

function RouteBoundary({
  children,
  standalone,
}: {
  children: ReactNode
  standalone: boolean
}) {
  const shellMounted = useShellMounted()
  return !standalone && shellMounted ? (
    children
  ) : (
    <main className="bg-background min-h-dvh">{children}</main>
  )
}

export function ApplicationPending({
  standalone = false,
}: {
  standalone?: boolean
}) {
  const shellMounted = useShellMounted()
  if (standalone || !shellMounted) return <AuthLoadingState />

  return <LoadingState />
}

export function ApplicationError({
  error,
  reset,
  standalone = false,
}: {
  error: unknown
  reset: () => void
  standalone?: boolean
}) {
  const router = useRouter()
  const shellMounted = useShellMounted()
  if (isApiError(error) && error.status === 403) {
    return (
      <RouteBoundary standalone={standalone}>
        <ForbiddenState />
      </RouteBoundary>
    )
  }

  const retry = () => {
    // Resetting React's boundary alone leaves failed route loads cached.
    void router.invalidate().then(reset)
  }

  // A failed authenticated beforeLoad runs outside AppShell even though the
  // router invokes the default boundary without `standalone`. Keep those
  // failures on the same full-page application-error surface as session-query
  // failures.
  if (standalone || !shellMounted) {
    return <AuthErrorPage {...getApplicationErrorCopy(error)} onRetry={retry} />
  }

  return (
    <RouteBoundary standalone={false}>
      <ErrorState
        title="Application request failed"
        description="This view could not be loaded. Try again to reload it."
        retry={retry}
      />
    </RouteBoundary>
  )
}

function getApplicationErrorCopy(
  error: unknown,
): Omit<AuthErrorPageProps, 'onRetry'> {
  let description = `${product.name} encountered an unexpected failure while starting. Try again to reload this view.`

  if (isApiError(error)) {
    if (error.status >= 500) {
      description = `The session service is unavailable (HTTP ${error.status}), so ${product.name} cannot complete startup.`
    } else if (error.status === 401) {
      description = `The startup session request was rejected (HTTP ${error.status}), so ${product.name} cannot complete startup.`
    } else {
      description = `The startup session request failed (HTTP ${error.status}), so ${product.name} cannot complete startup.`
    }
  }

  return {
    title: `${product.name} could not start`,
    noticeTitle: 'Application initialization failed',
    description,
    retryLabel: 'Try again',
  }
}

export function ApplicationNotFound() {
  useDocumentTitle('Page not found')
  const panel = (
    <AuthPanel title="Page not found">
      <div className="p-6">
        <Button asChild width="full">
          <Link to="/">Return to {product.name}</Link>
        </Button>
      </div>
    </AuthPanel>
  )
  return useShellMounted() ? (
    <div className="mx-auto max-w-[420px] px-4 py-12">{panel}</div>
  ) : (
    <AuthFrame>{panel}</AuthFrame>
  )
}
