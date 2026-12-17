import * as generated from '@/lib/api/openapi.gen'
import { isApiError } from '@/lib/api/errors'
import { collectPaginatedItems } from '@/lib/api/pagination'
import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query'

import { queryKeys } from '@/lib/query/query-keys'
import type { Server, ServerListOptions } from './api'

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

export function serverChange(before: Server, after: Server | undefined) {
  if (!after || before.scope_revision !== after.scope_revision) return 'scope'
  if (before.inventory_revision !== after.inventory_revision) return 'inventory'
}

/** Reuse the catalog request to invalidate only changed connections. */
export function useServerInventory(environmentId: string) {
  const client = useQueryClient()
  const queryKey = queryKeys.servers.catalog(environmentId)
  return useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const reconcile = (items: Server[]) => {
        const old = client.getQueryData<{ items: Server[] }>(queryKey)
        const current = new Map(items.map((item) => [item.id, item]))
        for (const before of old?.items ?? []) {
          const change = serverChange(before, current.get(before.id))
          if (change)
            void refreshServerSubtree(client, environmentId, before.id, change)
        }
      }
      try {
        const items = await collectPaginatedItems(
          (page) => generated.listServers(environmentId, page, { signal }),
          signal,
        )
        if (!signal.aborted) reconcile(items)
        return { items }
      } catch (error) {
        if (
          !signal.aborted &&
          isApiError(error) &&
          [401, 403, 404].includes(error.status)
        ) {
          reconcile([])
          client.setQueryData(queryKey, { items: [] })
        }
        throw error
      }
    },
    enabled: Boolean(environmentId),
    staleTime: 15_000,
    refetchOnMount: 'always',
    refetchOnWindowFocus: 'always',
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
  change?: 'scope' | 'inventory',
): Promise<void> {
  const queryKey = queryKeys.servers.detail(environmentId, serverId)
  void queryClient.cancelQueries({ queryKey })
  queryClient.removeQueries({
    queryKey,
    predicate: (query) =>
      query.meta?.zoneContinuation === true ||
      (change !== undefined && query.meta?.zoneRevision === true),
  })
  if (change === 'scope') return queryClient.resetQueries({ queryKey })
  return queryClient.invalidateQueries({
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
      onSettled: (_result, error, { environmentId, serverId }) => {
        return invalidateServerQueries(
          queryClient,
          environmentId,
          error ? serverId : undefined,
        )
      },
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
