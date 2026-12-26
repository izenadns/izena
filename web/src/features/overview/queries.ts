import { isReadDenied } from '@/lib/api/errors'
import * as generated from '@/lib/api/openapi.gen'
import { queryKeys } from '@/lib/query/query-keys'
import { useQuery } from '@tanstack/react-query'

export function useEnvironmentCensus(environmentId: string) {
  return useQuery(
    generated.getGetEnvironmentCensusQueryOptions(environmentId, {
      query: {
        queryKey: queryKeys.environments.census(environmentId),
        meta: { discardOnDenied: true, overviewEnvironment: environmentId },
        enabled: Boolean(environmentId),
        staleTime: 15_000,
        refetchInterval: (query) =>
          isReadDenied(query.state.error) ? false : 60_000,
      },
    }),
  )
}
