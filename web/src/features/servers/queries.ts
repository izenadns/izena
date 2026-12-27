import { serverParent } from '@/features/servers/server-parent'
import * as generated from '@/lib/api/openapi.gen'
import { isApiError, isReadDenied } from '@/lib/api/errors'
import { collectPaginatedItems } from '@/lib/api/pagination'
import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query'

import { queryKeys } from '@/lib/query/query-keys'
import type { Server } from './api'

/** Refresh persisted probe diagnostics while a server-backed view is open. */
const serverStatusRefreshIntervalMs = 60_000

export const serverQueryOptions = (environmentId: string, serverId: string) =>
  generated.getGetServerQueryOptions(environmentId, serverId, {
    query: {
      queryKey: queryKeys.parents.detail(environmentId, serverParent(serverId)),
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
        queryKey: [
          ...queryKeys.parents.detail(environmentId, serverParent(serverId)),
          'capabilities',
        ],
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
  const queryKey = queryKeys.parents.catalog(environmentId)
  return useQuery({
    queryKey,
    queryFn: async ({ signal }) => {
      const reconcile = (items: Server[]) => {
        const old = client.getQueryData<{ items: Server[] }>(queryKey)
        const current = new Map(items.map((item) => [item.id, item]))
        for (const before of old?.items ?? []) {
          const after = current.get(before.id)
          const change = serverChange(before, after)
          if (change)
            void refreshServerSubtree(client, environmentId, before.id, change)
        }
        void client.invalidateQueries({
          queryKey: queryKeys.items.directory(environmentId),
        })
      }
      try {
        const items = await collectPaginatedItems(
          (page) => generated.listServers(environmentId, page, { signal }),
          signal,
        )
        if (!signal.aborted) reconcile(items)
        return { items }
      } catch (error) {
        if (!signal.aborted && isReadDenied(error)) {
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

async function invalidateServerQueries(
  queryClient: QueryClient,
  environmentId: string,
  serverIds: string[] = [],
) {
  await Promise.all([
    queryClient.invalidateQueries({
      queryKey: queryKeys.parents.catalog(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.environments.census(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.audit.all(environmentId),
    }),
    ...serverIds.map((id) =>
      refreshServerSubtree(queryClient, environmentId, id),
    ),
  ])
}

async function refreshServerSubtree(
  queryClient: QueryClient,
  environmentId: string,
  serverId: string,
  change?: 'scope' | 'inventory',
): Promise<void> {
  const queryKey = queryKeys.parents.detail(
    environmentId,
    serverParent(serverId),
  )
  void queryClient.cancelQueries({ queryKey })
  queryClient.removeQueries({
    queryKey,
    predicate: (query) =>
      query.meta?.isContinuation === true ||
      (change !== undefined && query.meta?.zoneRevision === true),
  })
  if (change === 'scope') return queryClient.resetQueries({ queryKey })
  return queryClient.invalidateQueries({
    queryKey,
    predicate: (query) => query.meta?.isContinuation !== true,
  })
}

export function useCreateServer() {
  const queryClient = useQueryClient()
  return generated.useCreateServer({
    mutation: {
      gcTime: 0,
      onSettled: (server, _error, { environmentId }) =>
        invalidateServerQueries(
          queryClient,
          environmentId,
          server ? [server.id] : [],
        ),
    },
  })
}

export function useUpdateServer() {
  const queryClient = useQueryClient()
  return generated.useUpdateServer({
    mutation: {
      gcTime: 0,
      onSettled: (_server, _error, { environmentId, serverId }) =>
        invalidateServerQueries(queryClient, environmentId, [serverId]),
    },
  })
}

export function serverCleanupPending(error: unknown) {
  return isApiError(error) && error.code === 'server_cleanup_pending'
}

export function useDeleteServer() {
  const queryClient = useQueryClient()
  return generated.useDeleteServer({
    mutation: {
      onSettled: (_result, error, { environmentId, serverId }) => {
        const retired = !error || serverCleanupPending(error)
        if (retired)
          queryClient.removeQueries({
            queryKey: queryKeys.parents.detail(
              environmentId,
              serverParent(serverId),
            ),
          })
        return invalidateServerQueries(
          queryClient,
          environmentId,
          retired ? [] : [serverId],
        )
      },
    },
  })
}

export function useTestServer() {
  const client = useQueryClient()
  const refreshRelationships = useRefreshRelationships()
  return generated.useTestServer({
    mutation: {
      onSettled: (result, error, target) =>
        target.params?.endpoint_id
          ? refreshRelationships(result, error, target)
          : invalidateServerQueries(client, target.environmentId, [
              target.serverId,
            ]),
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
      await invalidateServerQueries(queryClient, environmentId, serverIds)
      return failures
    },
  })
}

export function useServerRelationships(
  environmentId: string,
  serverId: string,
) {
  return generated.useGetServerRelationships(environmentId, serverId, {
    query: {
      queryKey: [
        ...queryKeys.parents.detail(environmentId, serverParent(serverId)),
        'relationships',
      ],
      refetchInterval: serverStatusRefreshIntervalMs,
      gcTime: 0,
      retry: false,
    },
  })
}

// Address changes affect grouping without invalidating unrelated live reads.
function useRefreshRelationships() {
  const client = useQueryClient()
  return (
    _result: unknown,
    _error: unknown,
    { environmentId, serverId }: { environmentId: string; serverId: string },
  ) =>
    Promise.all([
      invalidateServerQueries(client, environmentId),
      client.invalidateQueries({
        queryKey: [
          ...queryKeys.parents.detail(environmentId, serverParent(serverId)),
          'relationships',
        ],
      }),
      client.invalidateQueries({
        queryKey: queryKeys.audit.parentAll(
          environmentId,
          serverParent(serverId),
        ),
      }),
    ])
}

export function useAttachServerMember() {
  return generated.useAttachServerMember({
    mutation: { gcTime: 0, onSettled: useRefreshRelationships() },
  })
}

export function useRemoveServerMember() {
  return generated.useRemoveServerMember({
    mutation: { onSettled: useRefreshRelationships() },
  })
}

export function useUpdateServerMember() {
  return generated.useUpdateServerMember({
    mutation: { gcTime: 0, onSettled: useRefreshRelationships() },
  })
}

export function useReplaceTransferListeners() {
  return generated.useReplaceTransferListeners({
    mutation: { onSettled: useRefreshRelationships() },
  })
}

export function useSetStorageConfirmation() {
  return generated.useSetStorageConfirmation({
    mutation: { onSettled: useRefreshRelationships() },
  })
}
