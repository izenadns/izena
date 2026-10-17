import * as generated from '@/lib/api/openapi.gen'
import { useQuery, useQueryClient } from '@tanstack/react-query'

import { queryKeys } from '@/lib/query/query-keys'

type ZoneQueryConfig = {
  enabled?: boolean
}

export const zonesQueryOptions = (
  environmentId: string,
  serverId: string,
  config: ZoneQueryConfig = {},
) =>
  generated.getListZonesQueryOptions(environmentId, serverId, {
    query: {
      queryKey: queryKeys.zones.all(environmentId, serverId),
      enabled: Boolean(environmentId && serverId) && (config.enabled ?? true),
      staleTime: 10_000,
    },
  })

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

export function useZones(
  environmentId: string,
  serverId: string,
  config: ZoneQueryConfig = {},
) {
  return useQuery(zonesQueryOptions(environmentId, serverId, config))
}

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

export function useNotifyZone() {
  const queryClient = useQueryClient()
  return generated.useNotifyZone({
    mutation: {
      onSettled: (_result, _error, { environmentId, serverId, zoneId }) =>
        invalidateZones(queryClient, environmentId, serverId, zoneId),
    },
  })
}
