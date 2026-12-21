import { serverQueryOptions } from '@/features/servers/queries'
import { zoneMetadataQueryOptions } from '@/features/zones/queries'
import { useMemo } from 'react'
import { useQueries } from '@tanstack/react-query'
import type { PersonalToken } from '../api'

export function useTokenDNSNames(grantsForNameReads: PersonalToken['grants']) {
  const tokenZoneRefs = useMemo(
    () => [
      ...new Map(
        grantsForNameReads
          .filter((grant) => grant.server_id && grant.zone_id)
          .map((grant) => [
            `${grant.environment_id}:${grant.server_id}:${grant.zone_id}`,
            {
              environmentId: grant.environment_id,
              serverId: grant.server_id!,
              zoneId: grant.zone_id!,
            },
          ]),
      ).values(),
    ],
    [grantsForNameReads],
  )
  const tokenZoneQueries = useQueries({
    queries: tokenZoneRefs.map(({ environmentId, serverId, zoneId }) =>
      zoneMetadataQueryOptions(environmentId, serverId, zoneId),
    ),
    combine: (results) => ({
      data: results.map((query) => query.data),
      isPending: results.some((query) => query.isPending),
    }),
  })
  const tokenServerRefs = useMemo(
    () => [
      ...new Map(
        grantsForNameReads
          .filter((grant) => grant.server_id)
          .map((grant) => [
            `${grant.environment_id}:${grant.server_id}`,
            { environmentId: grant.environment_id, serverId: grant.server_id! },
          ]),
      ).values(),
    ],
    [grantsForNameReads],
  )
  const tokenServerQueries = useQueries({
    queries: tokenServerRefs.map(({ environmentId, serverId }) =>
      serverQueryOptions(environmentId, serverId),
    ),
    combine: (results) => ({
      data: results.map((query) => query.data),
      isPending: results.some((query) => query.isPending),
    }),
  })
  const serverNames = useMemo(
    () =>
      new Map(
        tokenServerRefs.flatMap(({ environmentId, serverId }, index) => {
          const server = tokenServerQueries.data[index]
          return server
            ? [[`${environmentId}:${serverId}`, server.name] as const]
            : []
        }),
      ),
    [tokenServerRefs, tokenServerQueries.data],
  )
  const zoneNames = useMemo(
    () =>
      new Map(
        tokenZoneRefs.flatMap(({ environmentId, serverId, zoneId }, index) => {
          const zone = tokenZoneQueries.data[index]
          return zone
            ? [[`${environmentId}:${serverId}:${zoneId}`, zone.name] as const]
            : []
        }),
      ),
    [tokenZoneRefs, tokenZoneQueries.data],
  )
  return {
    serverNames,
    zoneNames,
    isPending: tokenServerQueries.isPending || tokenZoneQueries.isPending,
  }
}
