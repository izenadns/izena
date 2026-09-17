import type { QueryClient } from '@tanstack/react-query'
import { redirect } from '@tanstack/react-router'

import {
  isTransientSessionError,
  sessionQueryOptions,
} from '@/features/auth/queries'
import { isUnauthorized } from '@/lib/api/errors'
import { sanitizeLocalRedirect } from '@/lib/routing/navigation'

interface RouteLocation {
  href?: string
  pathname: string
}

function returnTo(location: RouteLocation): string {
  return sanitizeLocalRedirect(location.href ?? location.pathname)
}

function loginHref(returnPath: string): string {
  return `/auth/login?return_to=${encodeURIComponent(returnPath)}`
}

async function ensureSession(
  queryClient: QueryClient,
  location: RouteLocation,
) {
  try {
    return await queryClient.fetchQuery({
      ...sessionQueryOptions(),
      staleTime: 0,
    })
  } catch (error) {
    if (isUnauthorized(error)) {
      throw redirect({
        href: loginHref(returnTo(location)),
        replace: true,
        // `/auth/login` is owned by the Go server and starts Dex. It is not a
        // client route, so an internal router transition would render the
        // application's not-found boundary instead of reaching the server.
        reloadDocument: true,
      })
    }
    const cachedSession = queryClient.getQueryData(
      sessionQueryOptions().queryKey,
    )
    if (cachedSession && isTransientSessionError(error)) {
      // Leave the query error intact so the mounted session boundary pauses
      // interaction and owns recovery without discarding ordinary drafts.
      return cachedSession
    }
    throw error
  }
}

export async function requireAuthenticatedRoute({
  context,
  location,
}: {
  context: { queryClient: QueryClient }
  location: RouteLocation
}) {
  const session = await ensureSession(context.queryClient, location)
  if (session.password_change_required) {
    throw redirect({
      to: '/session/password-change',
      search: { redirect: returnTo(location) },
      replace: true,
    })
  }
  return { session }
}

export async function requirePasswordChangeRoute({
  context,
  location,
}: {
  context: { queryClient: QueryClient }
  location: RouteLocation
}) {
  // The same screen serves both the bootstrap-password gate and the
  // authenticated user's voluntary password change from the session menu.
  return { session: await ensureSession(context.queryClient, location) }
}
