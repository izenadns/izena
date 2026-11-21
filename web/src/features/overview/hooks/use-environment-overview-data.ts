import { useEnvironmentAudit } from '@/features/audit/queries'
import { useQueries, useQuery } from '@tanstack/react-query'

import { serversQueryOptions } from '@/features/servers/queries'
import { isServerReadEligible } from '@/features/servers/status'
import type { Zone } from '@/features/zones/api'
import { zonesQueryOptions } from '@/features/zones/queries'

// Only the overview calls this live-data hook. It is a bounded sample, not an
// implicit fleet scan. Full inventories remain in operational views.
const overviewServerLimit = 10

export function useEnvironmentOverviewData(
  environmentId: string | null | undefined,
) {
  const serversQuery = useQuery(
    serversQueryOptions(environmentId ?? '', {
      limit: overviewServerLimit,
      offset: 0,
    }),
  )
  const serversReady = Boolean(environmentId) && serversQuery.isSuccess
  const servers = serversReady ? serversQuery.data.items : []
  const serversComplete =
    serversReady && serversQuery.data.total === servers.length
  const eligible = servers.filter((server) =>
    isServerReadEligible(server.last_test_status),
  )
  const zoneQueries = useQueries({
    queries: eligible.map((server) =>
      zonesQueryOptions(environmentId ?? '', server.id),
    ),
  })
  const zonesByServer = new Map<string, Zone[]>()
  eligible.forEach((server, index) => {
    const query = zoneQueries[index]
    if (query?.isSuccess && !query.data.next_cursor)
      zonesByServer.set(server.id, query.data.items)
  })
  const zonesReady =
    serversComplete &&
    eligible.length === servers.length &&
    zoneQueries.every((query) => query.isSuccess && !query.data.next_cursor)
  const zones = [...zonesByServer.values()].flat()
  const dnssecReady =
    zonesReady && zones.every((zone) => typeof zone.dnssec === 'boolean')
  const auditQuery = useEnvironmentAudit(environmentId ?? '', { limit: 6 })
  return {
    auditQuery,
    servers,
    serversReady,
    totalServers: serversReady ? serversQuery.data.total : null,
    serversError: serversQuery.error,
    zonesByServer,
    zonesReady,
    zonesError: zoneQueries.some((query) => query.isError),
    signedZones: dnssecReady
      ? zones.filter((zone) => zone.dnssec).length
      : null,
  }
}
