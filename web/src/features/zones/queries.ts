import { serverParent } from '@/features/servers/server-parent'
import { useEffect } from 'react'
import * as generated from '@/lib/api/openapi.gen'
import {
  type InfiniteData,
  type QueryClient,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'

import { retryQuery } from '@/lib/query/query-client'
import { isGrantListKey, queryKeys } from '@/lib/query/query-keys'
import { isApiError, isReadDenied } from '@/lib/api/errors'
import { dnsNotDispatched, dnsEditConflict } from './mutation-error'
import type { Server } from '@/features/servers/api'

// Neither a new directory revision nor an expired continuation identifies
// which grants changed. Recheck active targets, including an open editor.
function recheckZoneAccess(client: QueryClient, environmentId: string) {
  void client.resetQueries({
    queryKey: queryKeys.environments.detail(environmentId),
    predicate: (query) => query.meta?.zoneRevision === true,
  })
  void client.invalidateQueries({
    queryKey: queryKeys.parents.catalog(environmentId),
  })
}

export function useDirectoryPages(
  environmentId: string,
  servers: Server[],
  filters: generated.ListEnvironmentZonesParams,
) {
  const scope = servers.map((s) => [s.id, s.scope_revision])
  const directory = useInfiniteQuery({
    queryKey: [...queryKeys.items.directory(environmentId), scope, filters],
    enabled: Boolean(environmentId && servers.length),
    queryFn: async ({ client, queryKey, signal, pageParam }) => {
      let page: generated.ZoneDirectory
      try {
        page = await generated.listEnvironmentZones(
          environmentId,
          pageParam ? { ...filters, cursor: pageParam } : filters,
          { signal },
        )
      } catch (error) {
        // Restarting the traversal clears the previous revision, so the
        // replacement first page cannot detect this change on its own.
        if (
          !signal.aborted &&
          pageParam &&
          isApiError(error) &&
          error.status === 409
        )
          recheckZoneAccess(client, environmentId)
        throw error
      }
      const previous =
        client.getQueryData<InfiniteData<generated.ZoneDirectory>>(queryKey)
      if (
        !signal.aborted &&
        !pageParam &&
        previous &&
        previous.pages[0]?.revision !== page.revision
      ) {
        // A poll can see a grant change before the server catalog does.
        // Infinite refetches commit all pages together. Withdraw old links
        // now, even if a later page is delayed or fails.
        if (previous.pages.length > 1)
          client.setQueryData(queryKey, {
            pages: [page],
            pageParams: [undefined],
          })
        recheckZoneAccess(client, environmentId)
      }
      return page
    },
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (page) => page.next_cursor,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: 'always',
  })
  const pending = directory.data?.pages[0]?.refresh_pending && !directory.error
  const { refetch } = directory
  useEffect(() => {
    if (!pending) return
    // After a short burst the normal inventory refresh takes over.
    const poll = window.setInterval(() => {
      if (!document.hidden) void refetch({ cancelRefetch: false })
    }, 2000)
    const stop = window.setTimeout(() => window.clearInterval(poll), 30000)
    return () => {
      window.clearInterval(poll)
      window.clearTimeout(stop)
    }
  }, [pending, refetch, environmentId])
  return directory
}

export function useRefreshDirectory(environmentId: string) {
  const client = useQueryClient()
  return generated.useRefreshEnvironmentZones({
    mutation: {
      onSuccess: () =>
        client.invalidateQueries({
          queryKey: queryKeys.items.directory(environmentId),
        }),
    },
  })
}

type ZoneQueryConfig = {
  cursor?: string
  enabled?: boolean
  generation?: string
}

export const zonesQueryOptions = (
  environmentId: string,
  serverId: string,
  config: ZoneQueryConfig = {},
) => {
  const key = queryKeys.items.all(environmentId, serverParent(serverId))
  return generated.getListZonesQueryOptions(
    environmentId,
    serverId,
    config.cursor ? { cursor: config.cursor } : undefined,
    {
      query: {
        queryKey: config.cursor
          ? [...key, { cursor: config.cursor, generation: config.generation }]
          : key,
        enabled: Boolean(environmentId && serverId) && (config.enabled ?? true),
        staleTime: config.cursor ? Infinity : 10_000,
        retry: config.cursor ? false : retryQuery,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        meta: config.cursor
          ? { isContinuation: true }
          : { discardOnDenied: true },
      },
    },
  )
}

type ZoneRevision = Pick<Server, 'inventory_revision' | 'scope_revision'>

// Never seed a new editor with a read started under an older catalog revision.
function zoneRevisionOptions(key: readonly string[], revision?: ZoneRevision) {
  return {
    queryKey: revision
      ? [
          ...key,
          {
            scope: revision.scope_revision,
            inventory: revision.inventory_revision,
          },
        ]
      : key,
    meta: { zoneRevision: Boolean(revision) },
  }
}

export const zoneQueryOptions = (
  environmentId: string,
  serverId: string,
  zoneId: string,
  revision?: ZoneRevision,
) => {
  const key = queryKeys.items.detail(
    environmentId,
    serverParent(serverId),
    zoneId,
  )
  return generated.getGetZoneQueryOptions(
    environmentId,
    serverId,
    zoneId,
    undefined,
    {
      query: {
        ...zoneRevisionOptions(key, revision),
        enabled: Boolean(environmentId && serverId && zoneId),
        // A denied detail must not outlive the workbench that masked it.
        // Subsequent visits can still join the shared server-side cache.
        gcTime: 0,
        retry: retryQuery,
        queryFn: async ({ client, queryKey, signal }) => {
          const state = client.getQueryState<generated.Zone>(queryKey)
          const refresh =
            state?.isInvalidated ||
            (state && state.errorUpdatedAt > state.dataUpdatedAt)
          // A changed exact role invalidates the older list of authorized
          // suppliers and copies. Cancel any directory read still in flight.
          const recheckDirectory = () => {
            if (signal.aborted) return
            void client.resetQueries({
              queryKey: queryKeys.items.directory(environmentId),
            })
            void client.invalidateQueries({
              queryKey: queryKeys.parents.catalog(environmentId),
            })
          }
          let zone: generated.Zone
          try {
            zone = await generated.getZone(
              environmentId,
              serverId,
              zoneId,
              refresh ? undefined : { 'Izena-Allow-Cached': 'true' },
              { signal },
            )
          } catch (error) {
            if (isReadDenied(error) && !isReadDenied(state?.error))
              recheckDirectory()
            throw error
          }
          if (state?.data && state.data.role !== zone.role) recheckDirectory()
          return zone
        },
        // Share active requests. The server alone decides whether an
        // observation is fresh enough to reuse on the next read.
        staleTime: 0,
      },
    },
  )
}

export const zoneMetadataQueryOptions = (
  environmentId: string,
  serverId: string,
  zoneId: string,
) =>
  generated.getGetZoneMetadataQueryOptions(environmentId, serverId, zoneId, {
    query: {
      queryKey: [
        ...queryKeys.items.detail(
          environmentId,
          serverParent(serverId),
          zoneId,
        ),
        'metadata',
      ],
      enabled: Boolean(environmentId && serverId && zoneId),
      staleTime: 10_000,
    },
  })

export function useZone(
  environmentId: string,
  serverId: string,
  zoneId: string,
  revision?: ZoneRevision,
) {
  return useQuery(zoneQueryOptions(environmentId, serverId, zoneId, revision))
}

function mayHaveChangedZoneOrGrants(error: unknown) {
  return !dnsNotDispatched(error) || (isApiError(error) && error.grantsRemoved)
}

export function invalidateZones(
  queryClient: ReturnType<typeof useQueryClient>,
  environmentId: string,
  serverId: string,
  zoneId?: string,
  error?: unknown,
): Promise<void> {
  const invalidations = [
    queryClient.invalidateQueries({
      queryKey: queryKeys.audit.all(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.audit.parentAll(
        environmentId,
        serverParent(serverId),
      ),
    }),
  ]
  if (!dnsNotDispatched(error) && !dnsEditConflict(error)) {
    invalidations.push(
      // Refresh aliases and the directory through the server catalog.
      queryClient.invalidateQueries({
        queryKey: queryKeys.parents.catalog(environmentId),
      }),
      queryClient.invalidateQueries({
        queryKey: queryKeys.items.all(environmentId, serverParent(serverId)),
        exact: true,
      }),
      queryClient.invalidateQueries({
        queryKey: queryKeys.environments.census(environmentId),
      }),
    )
  }
  if (zoneId && mayHaveChangedZoneOrGrants(error)) {
    const queryKey = queryKeys.items.detail(
      environmentId,
      serverParent(serverId),
      zoneId,
    )
    // Invalidation alone can reuse a first read started before the write.
    void queryClient.cancelQueries({ queryKey })
    invalidations.push(queryClient.invalidateQueries({ queryKey }))
  }
  return Promise.all(invalidations).then(() => undefined)
}

export function useZoneSettlement() {
  const client = useQueryClient()
  return (
    _result: unknown,
    error: unknown,
    {
      environmentId,
      serverId,
      zoneId,
    }: { environmentId: string; serverId: string; zoneId?: string },
  ) => invalidateZones(client, environmentId, serverId, zoneId, error)
}

export function useCreateZone() {
  return generated.useCreateZone({
    mutation: { onSettled: useZoneSettlement() },
  })
}

export function useDeleteZone() {
  const queryClient = useQueryClient()
  return generated.useDeleteZone({
    mutation: {
      onSettled: async (
        _result,
        error,
        { environmentId, serverId, zoneId },
      ) => {
        if (!error) {
          queryClient.removeQueries({
            queryKey: queryKeys.items.detail(
              environmentId,
              serverParent(serverId),
              zoneId,
            ),
          })
        }
        if (mayHaveChangedZoneOrGrants(error)) {
          // A single deletion can remove grants across several environments.
          await queryClient.resetQueries({
            queryKey: queryKeys.environments.all,
            predicate: ({ queryKey }) => isGrantListKey(queryKey),
          })
        }
        return invalidateZones(
          queryClient,
          environmentId,
          serverId,
          error ? zoneId : undefined,
          error,
        )
      },
    },
  })
}

export function usePatchZoneSettings() {
  return generated.usePatchZoneSettings({
    mutation: { onSettled: useZoneSettlement() },
  })
}

export function useZoneSettings(
  environmentId: string,
  server: Server,
  zoneId: string,
) {
  const key = [
    ...queryKeys.items.detail(environmentId, serverParent(server.id), zoneId),
    'settings',
  ]
  return generated.useGetZoneSettings(environmentId, server.id, zoneId, {
    query: zoneRevisionOptions(key, server),
  })
}

export function useSaveRRset() {
  const onSettled = useZoneSettlement()
  return useMutation({
    mutationFn: ({
      environmentId,
      serverId,
      zoneId,
      data,
      headers,
    }:
      | generated.ReplaceRRsetMutationVariables
      | generated.PatchRRsetMembersMutationVariables) =>
      'changes' in data
        ? generated.patchRRsetMembers(
            environmentId,
            serverId,
            zoneId,
            data,
            headers,
          )
        : generated.replaceRRset(
            environmentId,
            serverId,
            zoneId,
            data,
            headers,
          ),
    onSettled,
  })
}

export function useDeleteRRset() {
  return generated.useDeleteRRset({
    mutation: { onSettled: useZoneSettlement() },
  })
}

export function useDeleteRecord() {
  return generated.useDeleteRecord({
    mutation: { onSettled: useZoneSettlement() },
  })
}

export function useUpdateRecord() {
  return generated.useUpdateRecord({
    mutation: { onSettled: useZoneSettlement() },
  })
}

export function useCreateRecord() {
  return generated.useCreateRecord({
    mutation: { onSettled: useZoneSettlement() },
  })
}

const zoneActionRequests = {
  rectify: generated.rectifyZone,
  notify: generated.notifyZone,
  axfr: generated.axfrZone,
} satisfies Record<generated.DNSAction, typeof generated.notifyZone>

export function useZoneAction() {
  const onSettled = useZoneSettlement()
  return useMutation({
    mutationFn: ({
      environmentId,
      serverId,
      zoneId,
      action,
      headers,
      endpointId,
    }: {
      environmentId: string
      serverId: string
      zoneId: string
      headers: generated.NotifyZoneHeaders
      action: generated.DNSAction
      endpointId?: string
    }) =>
      zoneActionRequests[action](
        environmentId,
        serverId,
        zoneId,
        headers,
        endpointId ? { endpoint_id: endpointId } : undefined,
      ),
    onSettled,
  })
}
