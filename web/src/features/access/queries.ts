import * as generated from '@/lib/api/openapi.gen'
import {
  useInfiniteQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query'
import { queryKeys } from '@/lib/query/query-keys'
import type { PrincipalKind } from './api'
export function useEnvironmentGrants(environmentId: string) {
  return generated.useListEnvironmentGrants(environmentId, {
    query: {
      queryKey: queryKeys.environments.grants(environmentId),
      staleTime: 10_000,
    },
  })
}

export function useGrantableIdentities(
  environmentId: string,
  kind: PrincipalKind,
  search: string,
  enabled: boolean,
) {
  return useInfiniteQuery({
    queryKey: [
      ...queryKeys.environments.grants(environmentId),
      'identities',
      kind,
      search,
    ],
    initialPageParam: 0,
    queryFn: ({ pageParam, signal }) =>
      generated.listGrantableIdentities(
        environmentId,
        { principal_kind: kind, search, limit: 50, offset: pageParam },
        { signal },
      ),
    getNextPageParam: ({ offset, items, total }) => {
      const next = offset + items.length
      return items.length && next < total ? next : undefined
    },
    enabled: enabled && Boolean(environmentId),
    staleTime: 15_000,
  })
}

export function invalidateAuthorizationQueries(
  client: QueryClient,
): Promise<void> {
  return Promise.all([
    client.invalidateQueries({ queryKey: queryKeys.auth.all }),
    client.invalidateQueries({ queryKey: queryKeys.users.all }),
    client.invalidateQueries({
      queryKey: queryKeys.environments.all,
      predicate: (query) => query.meta?.zoneContinuation !== true,
    }),
    client.invalidateQueries({
      queryKey: ['identities'],
    }),
  ]).then(() => undefined)
}
export function useCreateEnvironmentGrant() {
  const client = useQueryClient()
  return generated.useCreateEnvironmentGrant({
    mutation: {
      onSettled: () => invalidateAuthorizationQueries(client),
    },
  })
}
export function useUpdateEnvironmentGrant() {
  const client = useQueryClient()
  return generated.useUpdateEnvironmentGrant({
    mutation: {
      onSettled: () => invalidateAuthorizationQueries(client),
    },
  })
}
export function useDeleteEnvironmentGrant() {
  const client = useQueryClient()
  return generated.useDeleteEnvironmentGrant({
    mutation: {
      onSettled: () => invalidateAuthorizationQueries(client),
    },
  })
}
