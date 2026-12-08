import * as generated from '@/lib/api/openapi.gen'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { queryKeys } from '@/lib/query/query-keys'
import { isApiError } from '@/lib/api/errors'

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
  generation?: number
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
              !zoneReadUnavailable(error) && failureCount < 1,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        ...(config.cursor ? { meta: { zoneContinuation: true } } : {}),
      },
    },
  )
}

export const zoneQueryOptions = (
  environmentId: string,
  serverId: string,
  zoneId: string,
) =>
  generated.getGetZoneQueryOptions(environmentId, serverId, zoneId, {
    query: {
      queryKey: queryKeys.zones.detail(environmentId, serverId, zoneId),
      enabled: Boolean(environmentId && serverId && zoneId),
      staleTime: 10_000,
    },
  })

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
) {
  return useQuery(zoneQueryOptions(environmentId, serverId, zoneId))
}

export function invalidateZones(
  queryClient: ReturnType<typeof useQueryClient>,
  environmentId: string,
  serverId: string,
  zoneId?: string,
) {
  const invalidations = [
    queryClient.invalidateQueries({
      queryKey: queryKeys.zones.all(environmentId, serverId),
      exact: true,
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.environments.census(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.audit.all(environmentId),
    }),
    queryClient.invalidateQueries({
      queryKey: queryKeys.audit.serverAll(environmentId, serverId),
    }),
  ]
  if (zoneId) {
    invalidations.push(
      queryClient.invalidateQueries({
        queryKey: queryKeys.zones.detail(environmentId, serverId, zoneId),
      }),
    )
  }
  return Promise.all(invalidations).then(() => undefined)
}

export function useCreateZone() {
  const queryClient = useQueryClient()
  return generated.useCreateZone({
    mutation: {
      onSettled: (_zone, _error, { environmentId, serverId }) =>
        invalidateZones(queryClient, environmentId, serverId),
    },
  })
}

export function useDeleteZone() {
  const queryClient = useQueryClient()
  return generated.useDeleteZone({
    mutation: {
      onSettled: (_result, error, { environmentId, serverId, zoneId }) => {
        if (!error) {
          queryClient.removeQueries({
            queryKey: queryKeys.zones.detail(environmentId, serverId, zoneId),
          })
        }
        return invalidateZones(
          queryClient,
          environmentId,
          serverId,
          error ? zoneId : undefined,
        )
      },
    },
  })
}

export function useReplaceRRset() {
  const queryClient = useQueryClient()
  return generated.useReplaceRRset({
    mutation: {
      onSettled: (_rrset, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}

export function useDeleteRRset() {
  const queryClient = useQueryClient()
  return generated.useDeleteRRset({
    mutation: {
      onSettled: (_result, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}

export function useDeleteRecord() {
  const queryClient = useQueryClient()
  return generated.useDeleteRecord({
    mutation: {
      onSettled: (_result, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}

export function useUpdateRecord() {
  const queryClient = useQueryClient()
  return generated.useUpdateRecord({
    mutation: {
      onSettled: (_result, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}

export function useCreateRecord() {
  const queryClient = useQueryClient()
  return generated.useCreateRecord({
    mutation: {
      onSettled: (_result, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}

const zoneActionRequests = {
  rectify: generated.rectifyZone,
  notify: generated.notifyZone,
  axfr: generated.axfrZone,
} satisfies Record<generated.DNSAction, typeof generated.notifyZone>

export function useZoneAction() {
  const queryClient = useQueryClient()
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
    onSettled: (_result, _error, { environmentId, serverId, zoneId }) =>
      invalidateZones(queryClient, environmentId, serverId, zoneId),
  })
}
