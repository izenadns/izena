import * as generated from '@/lib/api/openapi.gen'
import {
  partialMatchKey,
  queryOptions,
  useQuery,
  useQueryClient,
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

export function useEnvironmentDirectory(
  { search = '', limit = 100, offset = 0 }: EnvironmentListOptions,
  enabled: boolean,
) {
  const catalog = useEnvironmentCatalog()
  const key = queryKeys.environments.list(search, limit, offset)
  // The page can see a temporary grant between two identical catalog polls.
  // Refresh it on each successful poll, isolating earlier in-flight responses.
  const page = generated.useListEnvironments(
    { search, limit, offset },
    {
      query: {
        queryKey: [...key, catalog.dataUpdatedAt],
        enabled,
        placeholderData: (data, previous) =>
          previous && partialMatchKey(previous.queryKey, key)
            ? data
            : undefined,
        staleTime: 30_000,
      },
    },
  )
  return { page, catalog: catalog.isSuccess ? catalog.data : undefined }
}

export function useCreateEnvironment() {
  const queryClient = useQueryClient()
  return generated.useCreateEnvironment({
    mutation: {
      onSettled: () =>
        queryClient.invalidateQueries({
          queryKey: queryKeys.environments.inventories,
        }),
    },
  })
}

export function useUpdateEnvironment() {
  const queryClient = useQueryClient()
  return generated.useUpdateEnvironment({
    mutation: {
      onSettled: (_environment, _error, { environmentId }) =>
        Promise.all([
          queryClient.invalidateQueries({
            queryKey: queryKeys.environments.inventories,
          }),
          queryClient.invalidateQueries({
            queryKey: queryKeys.environments.census(environmentId),
          }),
          queryClient.invalidateQueries({
            queryKey: queryKeys.audit.all(environmentId),
          }),
        ]),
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
      onSettled: (_result, error, { environmentId }) =>
        Promise.all([
          queryClient.invalidateQueries({
            queryKey: queryKeys.environments.inventories,
          }),
          error &&
            queryClient.invalidateQueries({
              queryKey: queryKeys.environments.detail(environmentId),
            }),
        ]),
    },
  })
}
