import { useMemo } from 'react'

import type { Server } from '@/features/servers/api'
import { useServerInventory } from '@/features/servers/queries'
import { isServerReadEligible } from '@/features/servers/status'
import type { Zone } from '../api'
import { combineZonePagination, useZonePages } from './use-zone-pages'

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
  const pages = useZonePages(
    environmentId,
    serversForZoneReads.map((server) => server.id),
  )
  const zoneQueries = pages.map(({ first }) => first)
  const entries: ZoneEntry[] = serversForZoneReads.flatMap((server, index) =>
    (pages[index]?.items ?? []).map((zone) => ({
      key: zoneEntryKey(server.id, zone.id),
      server,
      zone,
    })),
  )
  const availableServers = serversForZoneReads.filter(
    (_, index) => zoneQueries[index]?.isSuccess,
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
    pagination: (serverId?: string) =>
      combineZonePagination(
        pages
          .filter((page) => !serverId || page.id === serverId)
          .map((page) => page.pagination),
      ),
    entries,
    zonesPending:
      serversForZoneReads.length > 0 &&
      zoneQueries.some((query) => query.isPending),
    zonesError,
    unreachableServers,
    hasServers: servers.length > 0,
  }
}
