import * as generated from '@/lib/api/openapi.gen'
import {
  queryOptions,
  useQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query'

import { collectPaginatedItems } from '@/lib/api/pagination'
import { queryKeys } from '@/lib/query/query-keys'
import type { EnvironmentListOptions } from './api'

export const environmentCatalogQueryOptions = () =>
  queryOptions({
    queryKey: queryKeys.environments.catalog,
    queryFn: async ({ signal }) => ({
      items: await collectPaginatedItems(
        (page) =>
          generated.listEnvironments({ search: '', ...page }, { signal }),
        signal,
      ),
    }),
    staleTime: 30_000,
  })

export function useEnvironmentCatalog() {
  return useQuery(environmentCatalogQueryOptions())
}

export const environmentsQueryOptions = ({
  search = '',
  limit = 100,
  offset = 0,
}: EnvironmentListOptions = {}) =>
  generated.getListEnvironmentsQueryOptions(
    { search, limit, offset },
    {
      query: {
        queryKey: queryKeys.environments.list(search, limit, offset),
        staleTime: 30_000,
      },
    },
  )

export function useCreateEnvironment() {
  const queryClient = useQueryClient()
  return generated.useCreateEnvironment({
    mutation: {
      onSettled: () => invalidateEnvironmentInventories(queryClient),
    },
  })
}

export function useUpdateEnvironment() {
  const queryClient = useQueryClient()
  return generated.useUpdateEnvironment({
    mutation: {
      onSettled: (_environment, _error, { environmentId }) => {
        return Promise.all([
          invalidateEnvironmentInventories(queryClient),
          queryClient.invalidateQueries({
            queryKey: queryKeys.environments.census(environmentId),
          }),
          queryClient.invalidateQueries({
            queryKey: queryKeys.audit.all(environmentId),
          }),
        ]).then(() => undefined)
      },
    },
  })
}

export function useDeleteEnvironment() {
  const queryClient = useQueryClient()
  return generated.useDeleteEnvironment({
    mutation: {
      onSuccess: (_result, { environmentId }) => {
        queryClient.removeQueries({
          queryKey: queryKeys.environments.detail(environmentId),
        })
      },
      onSettled: (_result, error, { environmentId }) => {
        return Promise.all([
          invalidateEnvironmentInventories(queryClient),
          ...(error
            ? [
                queryClient.invalidateQueries({
                  queryKey: queryKeys.environments.detail(environmentId),
                }),
              ]
            : []),
        ]).then(() => undefined)
      },
    },
  })
}

function invalidateEnvironmentInventories(
  queryClient: QueryClient,
): Promise<void> {
  return queryClient.invalidateQueries({
    queryKey: queryKeys.environments.inventories,
  })
}
