import { useQueries } from '@tanstack/react-query'
import { useMemo } from 'react'

import type { Server } from '@/features/servers/api'
import { useServerInventory } from '@/features/servers/queries'
import { isServerReadEligible } from '@/features/servers/status'
import type { Zone } from '../api'
import { zonesQueryOptions } from '../queries'

export type ZoneEntry = {
  key: string
  server: Server
  zone: Zone
}

function zoneEntryKey(serverId: string, zoneId: string): string {
  return `${serverId}:${zoneId}`
}

/** Compose the authorized public server and zone collections into the DNS workbench. */
export function useEnvironmentZoneWorkspace(environmentId: string) {
  const serversQuery = useServerInventory(environmentId)
  const servers = useMemo(
    () => serversQuery.data?.items ?? [],
    [serversQuery.data?.items],
  )
  const serversForZoneReads = useMemo(
    () =>
      servers.filter((server) => isServerReadEligible(server.last_test_status)),
    [servers],
  )
  const unreachableServers = useMemo(
    () =>
      servers.filter(
        (server) => !isServerReadEligible(server.last_test_status),
      ),
    [servers],
  )
  const zoneQueries = useQueries({
    queries: serversForZoneReads.map((server) =>
      zonesQueryOptions(environmentId, server.id),
    ),
  })
  const entries = useMemo<ZoneEntry[]>(
    () =>
      zoneQueries.flatMap((query, index) => {
        const server = serversForZoneReads[index]
        if (!server || !query.data) return []
        return query.data.map((zone) => ({
          key: zoneEntryKey(server.id, zone.id),
          server,
          zone,
        }))
      }),
    [serversForZoneReads, zoneQueries],
  )
  const availableServers = useMemo(
    () =>
      serversForZoneReads.filter(
        (_, index) =>
          zoneQueries[index]?.data !== undefined && !zoneQueries[index]?.error,
      ),
    [serversForZoneReads, zoneQueries],
  )
  const zonesError = zoneQueries.find((query) => query.error)?.error ?? null

  return {
    serversQuery,
    zonesPartial: Boolean(
      unreachableServers.length > 0 || zonesError || serversQuery.error,
    ),
    servers,
    availableServers,
    zoneQueries,
    entries,
    zonesPending:
      serversForZoneReads.length > 0 &&
      zoneQueries.some((query) => query.isPending),
    zonesError,
    unreachableServers,
    hasServers: servers.length > 0,
  }
}
