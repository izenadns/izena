import { useEffect, useMemo } from 'react'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { useReadDenied } from '@/hooks/use-read-denied'
import { useInventoryExpiry } from '@/hooks/use-inventory-expiry'
import { useQueryClient } from '@tanstack/react-query'
import type { ZoneCopy } from '@/lib/api/openapi.gen'
import { isApiError } from '@/lib/api/errors'
import { queryKeys } from '@/lib/query/query-keys'
import type { Server } from '@/features/servers/api'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import { useServerInventory } from '@/features/servers/queries'
import { isServerReadEligible } from '@/features/servers/status'
import { useDirectoryPages, useRefreshDirectory } from '../queries'
import type { DnsSearch } from '../search'
import type { ZonePagination } from './use-zone-pages'

export type ZoneEntry = Pick<ZoneCopy, 'zone'> & {
  key: string
  server: Server
  unresolved?: boolean
  transfer_role?: ZoneCopy['transfer_role']
  view?: string | undefined
  suppliers?: string[] | undefined
}
export type ZoneGroup = {
  entry: ZoneEntry
  copies: ZoneEntry[]
  hasMore: boolean
}

function selectZone(groups: ZoneGroup[], serverId?: string, zoneId?: string) {
  for (const group of groups) {
    const entry = serverId
      ? group.copies.find(
          (copy) =>
            copy.server.id === serverId && (!zoneId || copy.zone.id === zoneId),
        )
      : group.entry
    if (entry) return { group, entry }
  }
}

export function useEnvironmentZoneWorkspace(
  environmentId: string,
  search: DnsSearch,
) {
  const client = useQueryClient()
  const catalog = useEnvironmentCatalog()
  const environmentRole = catalog.data?.items.find(
    (e) => e.id === environmentId,
  )?.role
  const serversQuery = useServerInventory(environmentId)
  const servers = useMemo(
    () => serversQuery.data?.items ?? [],
    [serversQuery.data],
  )
  const availableServers = servers.filter((server) =>
    isServerReadEligible(server.last_test_status),
  )
  const term = search.zoneQ.trim()
  const debouncedTerm = useDebouncedValue(term, term ? 300 : 0)
  const directory = useDirectoryPages(environmentId, servers, {
    ...(term && debouncedTerm ? { search: debouncedTerm } : {}),
    ...(search.kind === 'all' ? {} : { kind: search.kind }),
    ...(search.serverFilter === 'all'
      ? {}
      : { server_id: search.serverFilter }),
  })
  const refresh = useRefreshDirectory(environmentId)
  const denied = useReadDenied(directory)
  const changed = isApiError(directory.error) && directory.error.status === 409
  const first = directory.data?.pages[0]
  const stale = useInventoryExpiry(first?.expires_at, directory.refetch)
  useEffect(() => {
    if (changed)
      void client.resetQueries({
        queryKey: queryKeys.items.directory(environmentId),
      })
  }, [changed, client, environmentId])
  const pages = denied || changed || stale ? undefined : directory.data
  const serversById = useMemo(
    () => new Map((denied ? [] : servers).map((server) => [server.id, server])),
    [denied, servers],
  )
  const groups = useMemo(() => {
    const groups: ZoneGroup[] = []
    // Only the last row can continue. Separate same-name zones stay separate.
    for (const page of pages?.pages ?? []) {
      for (const row of page.items) {
        const last = groups.at(-1)
        const previous = last?.hasMore ? last : undefined
        const copies: ZoneEntry[] = previous?.copies ?? []
        for (const copy of row.copies) {
          const server = serversById.get(copy.server_id)
          if (!server) continue
          copies.push({
            key: server.id + ':' + copy.zone.id,
            server,
            zone: copy.zone,
            unresolved: row.unresolved,
            view: copy.view,
            transfer_role: copy.transfer_role,
            suppliers: copy.suppliers?.flatMap(
              (source) => serversById.get(source.server_id)?.name ?? [],
            ),
          })
        }
        const hasMore = Boolean(row.more_copies)
        if (previous) previous.hasMore = hasMore
        else if (copies[0]) groups.push({ copies, entry: copies[0], hasMore })
      }
    }
    return groups
  }, [pages, serversById])
  const selection = useMemo(
    () => selectZone(groups, search.server, search.zone),
    [groups, search.server, search.zone],
  )
  const pagination: ZonePagination = {
    hasMore: directory.hasNextPage || directory.isFetchNextPageError,
    pending: directory.isFetching,
    error: directory.isFetchNextPageError,
    loadMore: () => {
      if (!directory.isFetching) void directory.fetchNextPage()
    },
    restart: () =>
      void client.resetQueries({
        queryKey: queryKeys.items.directory(environmentId),
      }),
  }
  const canRefresh = servers.some((s) => s.role)
  const skippedServers = servers.length !== availableServers.length
  const refreshFailed =
    directory.isError || refresh.isError || first?.refresh_failed
  return {
    catalog,
    environmentRole,
    ownsEnvironment: environmentRole === 'owner',
    serversQuery,
    servers,
    serversById,
    availableServers,
    hasServers: servers.length > 0,
    groups,
    selection,
    denied,
    directory,
    pagination,
    kinds: first?.kinds ?? [],
    skippedServers,
    zonesPartial:
      skippedServers || !first?.complete || directory.isError || stale,
    zonesRefreshing:
      !skippedServers &&
      !refreshFailed &&
      (!first?.complete || !first.items.length) &&
      first?.refresh_pending,
    zonesPending: servers.length > 0 && directory.isPending,
    canRefresh,
    refreshRequestPending: refresh.isPending,
    refreshFailed,
    refresh: () => {
      if (refresh.isPending) return
      if (canRefresh && !first?.refresh_pending)
        refresh.mutate({ environmentId })
      else void directory.refetch({ cancelRefetch: false })
    },
  }
}
