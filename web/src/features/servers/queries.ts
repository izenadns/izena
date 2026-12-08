import * as generated from '@/lib/api/openapi.gen'
import { collectPaginatedItems } from '@/lib/api/pagination'
import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query'

import { queryKeys } from '@/lib/query/query-keys'
import type { ServerListOptions } from './api'

/** Refresh persisted probe diagnostics while a server-backed view is open. */
const serverStatusRefreshIntervalMs = 60_000

export const serversQueryOptions = (
  environmentId: string,
  { limit = 50, offset = 0 }: ServerListOptions = {},
) =>
  generated.getListServersQueryOptions(
    environmentId,
    { limit, offset },
    {
      query: {
        queryKey: queryKeys.servers.list(environmentId, limit, offset),
        enabled: Boolean(environmentId),
        staleTime: 15_000,
        refetchInterval: serverStatusRefreshIntervalMs,
      },
    },
  )

export const serverQueryOptions = (environmentId: string, serverId: string) =>
  generated.getGetServerQueryOptions(environmentId, serverId, {
    query: {
      queryKey: queryKeys.servers.detail(environmentId, serverId),
      enabled: Boolean(environmentId && serverId),
      staleTime: 15_000,
      refetchInterval: serverStatusRefreshIntervalMs,
    },
  })

export function useServerProviders() {
  return useQuery(
    generated.getListServerProvidersQueryOptions({
      query: { staleTime: 60_000 },
    }),
  )
}

export function useServerCapabilities(environmentId: string, serverId: string) {
  return useQuery(
    generated.getGetServerCapabilitiesQueryOptions(environmentId, serverId, {
      query: {
        queryKey: queryKeys.servers.capabilities(environmentId, serverId),
        enabled: Boolean(environmentId && serverId),
        staleTime: 15_000,
      },
    }),
  )
}

/** Complete sidebar catalog, refreshed with the persisted connection diagnostics. */
export function useServerInventory(environmentId: string) {
  return useQuery({
    queryKey: queryKeys.servers.catalog(environmentId),
    queryFn: async ({ signal }) => ({
      items: await collectPaginatedItems(
        (page) => generated.listServers(environmentId, page, { signal }),
        signal,
      ),
    }),
    enabled: Boolean(environmentId),
    staleTime: 15_000,
    refetchInterval: serverStatusRefreshIntervalMs,
  })
}

function invalidateServerInventoryAndActivity(
  queryClient: QueryClient,
  environmentId: string,
): Promise<void> {
  return Promise.all([
    queryClient.invalidateQueries({
      queryKey: queryKeys.servers.inventories(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.environments.census(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.audit.all(environmentId),
    }),
  ]).then(() => undefined)
}

function invalidateServerQueries(
  queryClient: QueryClient,
  environmentId: string,
  serverId?: string,
): Promise<void> {
  const invalidations = [
    invalidateServerInventoryAndActivity(queryClient, environmentId),
  ]
  if (serverId)
    invalidations.push(
      refreshServerSubtree(queryClient, environmentId, serverId),
    )
  return Promise.all(invalidations).then(() => undefined)
}

async function refreshServerSubtree(
  queryClient: QueryClient,
  environmentId: string,
  serverId: string,
): Promise<void> {
  const queryKey = queryKeys.servers.detail(environmentId, serverId)
  await queryClient.cancelQueries({ queryKey })
  await queryClient.invalidateQueries({
    queryKey,
    predicate: (query) => query.meta?.zoneContinuation !== true,
  })
}

export function useCreateServer() {
  const queryClient = useQueryClient()
  return generated.useCreateServer({
    mutation: {
      gcTime: 0,
      onSettled: (server, _error, { environmentId }) =>
        invalidateServerQueries(queryClient, environmentId, server?.id),
    },
  })
}

export function useUpdateServer() {
  const queryClient = useQueryClient()
  return generated.useUpdateServer({
    mutation: {
      gcTime: 0,
      onSettled: (_server, _error, { environmentId, serverId }) =>
        invalidateServerQueries(queryClient, environmentId, serverId),
    },
  })
}

export function useDeleteServer() {
  const queryClient = useQueryClient()
  return generated.useDeleteServer({
    mutation: {
      onSuccess: (_result, { environmentId, serverId }) => {
        queryClient.removeQueries({
          queryKey: queryKeys.servers.detail(environmentId, serverId),
        })
      },
      onSettled: (_result, error, { environmentId, serverId }) =>
        invalidateServerQueries(
          queryClient,
          environmentId,
          error ? serverId : undefined,
        ),
    },
  })
}

export function useTestServer() {
  const queryClient = useQueryClient()
  return generated.useTestServer({
    mutation: {
      onSettled: (_result, _error, { environmentId, serverId }) =>
        invalidateServerQueries(queryClient, environmentId, serverId),
    },
  })
}

export function useTestServers() {
  const queryClient = useQueryClient()
  return useMutation({
    retry: false,
    mutationFn: async ({
      environmentId,
      serverIds,
    }: {
      environmentId: string
      serverIds: string[]
    }) => {
      const failures: { serverId: string; error: unknown }[] = []
      for (const serverId of serverIds) {
        try {
          await generated.testServer(environmentId, serverId)
        } catch (error) {
          failures.push({ serverId, error })
        }
      }
      await Promise.all([
        invalidateServerInventoryAndActivity(queryClient, environmentId),
        ...serverIds.map((serverId) =>
          refreshServerSubtree(queryClient, environmentId, serverId),
        ),
      ])
      return failures
    },
  })
}
