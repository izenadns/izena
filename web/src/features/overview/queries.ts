import { isApiError } from '@/lib/api/errors'
import * as generated from '@/lib/api/openapi.gen'
import { queryKeys } from '@/lib/query/query-keys'
import { useQuery } from '@tanstack/react-query'

const censusRefreshIntervalMs = 60_000
const censusPendingRefreshIntervalMs = 5_000

function isTerminalCensusError(error: unknown): boolean {
  return (
    isApiError(error) &&
    (error.status === 401 || error.status === 403 || error.status === 404)
  )
}

const environmentCensusQueryOptions = (environmentId: string) =>
  generated.getGetEnvironmentCensusQueryOptions(environmentId, {
    query: {
      queryKey: queryKeys.environments.census(environmentId),
      enabled: Boolean(environmentId),
      staleTime: 15_000,
      refetchInterval: (query) => {
        if (
          query.state.status === 'error' &&
          isTerminalCensusError(query.state.error)
        ) {
          return false
        }
        return query.state.data && !query.state.data.collected_at
          ? censusPendingRefreshIntervalMs
          : censusRefreshIntervalMs
      },
    },
  })

export function useEnvironmentCensus(environmentId: string) {
  return useQuery(environmentCensusQueryOptions(environmentId))
}
