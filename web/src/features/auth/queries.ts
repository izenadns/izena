import { clearCsrfToken } from '@/lib/api/client'
import { isApiError, isReadDenied } from '@/lib/api/errors'
import { useGetSystemCapabilities } from '@/lib/api/openapi.gen'
import { queryKeys } from '@/lib/query/query-keys'
import { queryOptions, useQuery, type QueryClient } from '@tanstack/react-query'
import { getSession } from './api'

export function isTransientSessionError(error: unknown): boolean {
  return isApiError(error) && error.kind === 'transient'
}

export const sessionQueryOptions = () =>
  queryOptions({
    queryKey: queryKeys.auth.session,
    queryFn: ({ signal }) => getSession(signal),
    networkMode: 'always',
    refetchOnReconnect: true,
    staleTime: 30_000,
    retry: (failureCount, error) =>
      isTransientSessionError(error) && failureCount < 1,
  })

/**
 * Remove browser-owned protected state after logout or session expiry. The
 * server remains the authorization boundary; this only prevents stale UI data
 * from being rendered while the next session is established.
 */
export async function clearProtectedQueryData(
  queryClient: QueryClient,
): Promise<void> {
  clearCsrfToken()

  await queryClient.cancelQueries()
  queryClient.removeQueries()
}

/**
 * Shared React boundary for the authenticated session query.
 *
 * Keeping the query definition in `queries.ts` lets route guards and
 * non-React code reuse it, while this hook gives components one feature-local
 * entry point for the session state and refresh policy.
 */
export function useAuthSession({ poll = false }: { poll?: boolean } = {}) {
  return useQuery({
    ...sessionQueryOptions(),
    refetchInterval: poll ? 30_000 : false,
  })
}

export function useSystemAccess({
  enabled = true,
  poll = false,
}: { enabled?: boolean; poll?: boolean } = {}) {
  const session = useAuthSession()
  const available =
    enabled && session.isSuccess && !session.data.password_change_required
  const capability = useGetSystemCapabilities({
    query: {
      queryKey: queryKeys.auth.capabilities(session.data?.user_id),
      gcTime: 0,
      meta: { discardOnDenied: true },
      enabled: available,
      networkMode: 'always',
      refetchOnReconnect: true,
      staleTime: 30_000,
      refetchInterval: available && poll ? 30_000 : false,
    },
  })
  const denied =
    isReadDenied(capability.error) || capability.data?.is_system_admin === false
  return {
    available,
    capability,
    denied,
    isSystemAdmin:
      available && capability.isSuccess && capability.data.is_system_admin,
  }
}

export function useSystemAdminCapability(options?: { enabled?: boolean }) {
  return useSystemAccess(options).isSystemAdmin
}
