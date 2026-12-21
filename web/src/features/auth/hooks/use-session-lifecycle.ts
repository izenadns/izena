import { useQueryClient } from '@tanstack/react-query'
import { useNavigate, useRouter, useRouterState } from '@tanstack/react-router'
import { useEffect, useLayoutEffect, useState } from 'react'

import {
  isTransientSessionError,
  useAuthSession,
} from '@/features/auth/queries'
import { clearCsrfToken, setCsrfToken } from '@/lib/api/client'
import { isUnauthorized } from '@/lib/api/errors'
import { sanitizePostAuthRedirect } from '@/lib/routing/navigation'
import { clearProtectedQueryData } from '../queries'
import { useLogout } from './use-logout'
import { useSessionActivity } from './use-session-activity'

/** Mount once in the shell or password page; other consumers use useAuthSession. */
export function useSessionLifecycle(
  boundary: 'protected' | 'password-change',
  returnTo?: string,
  preserveSecret = false,
) {
  const [logoutUnconfirmed, setLogoutUnconfirmed] = useState(false)
  const logoutMutation = useLogout(() => setLogoutUnconfirmed(true))
  const holdRedirect = preserveSecret || logoutMutation.isPending
  const session = useAuthSession({ poll: !logoutMutation.isPending })
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  // The shell can mount before the first route resolves. Keep that URL
  // while a pending session redirect replaces the router's location.
  const router = useRouter()
  const [initialHref] = useState(() => router.state.location.href)
  const href = useRouterState({
    select: ({ resolvedLocation }) => resolvedLocation?.href ?? initialHref,
  })
  const binding = session.data
    ? `${session.data.user_id}:${session.data.csrf_token}`
    : undefined
  const [originalBinding, setOriginalBinding] = useState(binding)
  if (originalBinding === undefined && binding !== undefined)
    setOriginalBinding(binding)
  const sessionChanged =
    binding !== undefined &&
    originalBinding !== undefined &&
    binding !== originalBinding
  // A passive poll can observe a replacement session while a one-time
  // credential still holds the previous screen open.
  const csrf = session.data?.csrf_token
  useLayoutEffect(() => {
    if (sessionChanged) clearCsrfToken()
    else if (session.isSuccess && csrf) setCsrfToken(csrf)
  }, [sessionChanged, session.isSuccess, csrf, session.dataUpdatedAt])

  const revalidationUnavailable = Boolean(
    session.data &&
    !sessionChanged &&
    session.isError &&
    isTransientSessionError(session.error),
  )
  useSessionActivity(
    session.data,
    !holdRedirect && session.isSuccess && !sessionChanged,
  )
  const redirect = sanitizePostAuthRedirect(returnTo ?? href)
  const expired = session.isError && isUnauthorized(session.error)
  // A successful recheck means any later 401 is an ordinary expiry.
  if (logoutUnconfirmed && !logoutMutation.isPending && session.isSuccess)
    setLogoutUnconfirmed(false)
  const gated =
    boundary === 'protected' &&
    session.isSuccess &&
    session.data.password_change_required

  useEffect(() => {
    if (!sessionChanged || holdRedirect) return
    void clearProtectedQueryData(queryClient).then(() =>
      navigate({
        href: redirect,
        reloadDocument: true,
        replace: true,
        ignoreBlocker: true,
      }),
    )
  }, [binding, sessionChanged, holdRedirect, navigate, queryClient, redirect])

  useEffect(() => {
    if (sessionChanged) return
    if (holdRedirect || (!expired && !gated)) return
    if (expired) {
      void navigate({
        to: '/session/ended',
        search: {
          reason: logoutUnconfirmed ? 'logout_unconfirmed' : 'expired',
          redirect,
        },
        replace: true,
        ignoreBlocker: true,
      }).then(() => clearProtectedQueryData(queryClient))
      return
    }
    void clearProtectedQueryData(queryClient).then(() =>
      navigate({
        to: '/session/password-change',
        search: { redirect },
        replace: true,
        ignoreBlocker: true,
      }),
    )
  }, [
    expired,
    logoutUnconfirmed,
    gated,
    holdRedirect,
    sessionChanged,
    navigate,
    queryClient,
    redirect,
  ])

  return { ...session, sessionChanged, revalidationUnavailable, logoutMutation }
}
