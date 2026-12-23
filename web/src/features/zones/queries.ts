import * as generated from '@/lib/api/openapi.gen'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { retryQuery } from '@/lib/query/query-client'
import { queryKeys } from '@/lib/query/query-keys'
import { isApiError } from '@/lib/api/errors'
import { dnsNotDispatched, dnsEditConflict } from './mutation-error'
import type { Server } from '@/features/servers/api'

export function zoneReadUnavailable(error: unknown): boolean {
  return (
    isApiError(error) &&
    (error.kind === 'forbidden' ||
      error.kind === 'unauthenticated' ||
      error.kind === 'not-found')
  )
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
  const key = queryKeys.zones.all(environmentId, serverId)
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
        retry: config.cursor
          ? false
          : (failureCount, error) =>
              !zoneReadUnavailable(error) && retryQuery(failureCount, error),
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        ...(config.cursor ? { meta: { zoneContinuation: true } } : {}),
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
  const key = queryKeys.zones.detail(environmentId, serverId, zoneId)
  return generated.getGetZoneQueryOptions(
    environmentId,
    serverId,
    zoneId,
    undefined,
    {
      query: {
        ...zoneRevisionOptions(key, revision),
        enabled: Boolean(environmentId && serverId && zoneId),
        queryFn: async ({ client, queryKey, signal }) => {
          const state = client.getQueryState(queryKey)
          const refresh =
            state?.isInvalidated ||
            (state && state.errorUpdatedAt > state.dataUpdatedAt)
          const started = performance.now()
          const zone = await generated.getZone(
            environmentId,
            serverId,
            zoneId,
            refresh ? undefined : { 'Izena-Allow-Cached': 'true' },
            { signal },
          )
          // A cache hit must not start a second ten-second freshness window.
          const elapsed = Math.ceil(performance.now() - started)
          return {
            ...zone,
            cache_ttl_ms: Math.max(0, (zone.cache_ttl_ms ?? 0) - elapsed),
          }
        },
        staleTime: ({ state }) => state.data?.cache_ttl_ms ?? 0,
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
        ...queryKeys.zones.detail(environmentId, serverId, zoneId),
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
  return (
    !dnsNotDispatched(error) || (isApiError(error) && error.zoneGrantsRemoved)
  )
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
      queryKey: queryKeys.audit.serverAll(environmentId, serverId),
    }),
  ]
  if (!dnsNotDispatched(error) && !dnsEditConflict(error)) {
    invalidations.push(
      queryClient.invalidateQueries({
        queryKey: queryKeys.zones.all(environmentId, serverId),
        exact: true,
      }),
      queryClient.invalidateQueries({
        queryKey: queryKeys.environments.census(environmentId),
      }),
    )
  }
  if (zoneId && mayHaveChangedZoneOrGrants(error)) {
    const queryKey = queryKeys.zones.detail(environmentId, serverId, zoneId)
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
            queryKey: queryKeys.zones.detail(environmentId, serverId, zoneId),
          })
        }
        if (mayHaveChangedZoneOrGrants(error)) {
          // A single deletion can remove grants across several environments.
          await queryClient.resetQueries({
            queryKey: queryKeys.environments.all,
            predicate: ({ queryKey }) =>
              queryKey.length === 3 && queryKey[2] === 'grants',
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
  const key = queryKeys.zones.settings(environmentId, server.id, zoneId)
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
    }: {
      environmentId: string
      serverId: string
      zoneId: string
      action: generated.DNSAction
    }) => zoneActionRequests[action](environmentId, serverId, zoneId),
    onSettled,
  })
}
