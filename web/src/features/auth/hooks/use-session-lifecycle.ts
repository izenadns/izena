import { useQueryClient } from '@tanstack/react-query'
import { useLocation, useNavigate } from '@tanstack/react-router'
import { useEffect, useState } from 'react'

import {
  isTransientSessionError,
  useAuthSession,
} from '@/features/auth/queries'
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
  const logoutMutation = useLogout()
  const holdRedirect = preserveSecret || logoutMutation.isPending
  const session = useAuthSession({ poll: !logoutMutation.isPending })
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const href = useLocation({ select: (location) => location.href })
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
    let cancelled = false
    void clearProtectedQueryData(queryClient).then(async () => {
      if (cancelled) return
      if (expired) {
        await navigate({
          to: '/session/ended',
          search: { reason: 'expired', redirect },
          replace: true,
          ignoreBlocker: true,
        })
      } else {
        await navigate({
          to: '/session/password-change',
          search: { redirect },
          replace: true,
          ignoreBlocker: true,
        })
      }
    })
    return () => {
      cancelled = true
    }
  }, [
    expired,
    gated,
    holdRedirect,
    sessionChanged,
    navigate,
    queryClient,
    redirect,
  ])

  return { ...session, sessionChanged, revalidationUnavailable, logoutMutation }
}
