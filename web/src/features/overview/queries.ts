import { isApiError } from '@/lib/api/errors'
import * as generated from '@/lib/api/openapi.gen'
import { queryKeys } from '@/lib/query/query-keys'
import { useQuery } from '@tanstack/react-query'

// One bounded burst per pending interval. Removing the query (including
// on logout) also discards its clock.
const pendingSince = new WeakMap<object, number>()
const normalInterval = 60_000
const pendingInterval = 5_000
const pendingWindow = 60_000

function isTerminalCensusError(error: unknown): boolean {
  return (
    isApiError(error) &&
    (error.status === 401 || error.status === 403 || error.status === 404)
  )
}

export function useEnvironmentCensus(environmentId: string) {
  return useQuery(
    generated.getGetEnvironmentCensusQueryOptions(environmentId, {
      query: {
        queryKey: queryKeys.environments.census(environmentId),
        enabled: Boolean(environmentId),
        staleTime: 15_000,
        refetchInterval: (query) => {
          const { data, error } = query.state
          if (isTerminalCensusError(error)) return false
          if (!data?.refresh_pending) {
            pendingSince.delete(query)
            return normalInterval
          }
          const now = performance.now()
          const start = pendingSince.get(query) ?? now
          pendingSince.set(query, start)
          return now - start < pendingWindow ? pendingInterval : normalInterval
        },
      },
    }),
  )
}
