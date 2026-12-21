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

export async function invalidateAuthorizationQueries(client: QueryClient) {
  await Promise.all([
    client.invalidateQueries({ queryKey: queryKeys.auth.all }),
    client.invalidateQueries({ queryKey: queryKeys.users.all }),
    client.invalidateQueries({
      queryKey: queryKeys.environments.all,
      predicate: (query) => query.meta?.zoneContinuation !== true,
    }),
    client.invalidateQueries({ queryKey: queryKeys.identities.all }),
  ])
}

// A failed response can follow a committed change. Recheck access either way.
export function useAuthorizationMutationOptions() {
  const client = useQueryClient()
  return { onSettled: () => invalidateAuthorizationQueries(client) }
}

export function useCreateEnvironmentGrant() {
  return generated.useCreateEnvironmentGrant({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useUpdateEnvironmentGrant() {
  return generated.useUpdateEnvironmentGrant({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useDeleteEnvironmentGrant() {
  return generated.useDeleteEnvironmentGrant({
    mutation: useAuthorizationMutationOptions(),
  })
}
