import { useQueries, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { isApiError } from '@/lib/api/errors'
import { queryKeys } from '@/lib/query/query-keys'

import { zoneReadUnavailable, zonesQueryOptions } from '../queries'
import type { Zone } from '../api'

export type ZonePagination = {
  hasMore: boolean
  pending: boolean
  error: boolean
  loadMore: () => void
  restart?: () => void
}

type PageChain = { generation: number; cursors: string[] }

/** Keep each connection's cursor chain independent and restart it on refresh. */
export function useZonePages(environmentId: string, serverIds: string[]) {
  const client = useQueryClient()
  const scope = JSON.stringify([environmentId, [...serverIds].sort()])
  const [requested, setRequested] = useState<{
    scope: string
    chains: Record<string, PageChain>
  }>({ scope, chains: {} })
  if (requested.scope !== scope) setRequested({ scope, chains: {} })

  const initial = useQueries({
    queries: serverIds.map((id) => zonesQueryOptions(environmentId, id)),
  })
  const chains = serverIds.map((id, index) => {
    const first = initial[index]!
    const chain = requested.scope === scope ? requested.chains[id] : undefined
    const scopeLost = zoneReadUnavailable(first.error)
    return {
      id,
      first,
      scopeLost,
      // A reloaded first page establishes a new continuation chain, even if its rows match.
      cursors:
        !scopeLost && chain?.generation === first.dataUpdatedAt
          ? chain.cursors
          : [],
    }
  })
  const continuation = useQueries({
    queries: chains.flatMap(({ id, first, cursors }) =>
      cursors.map((cursor) =>
        zonesQueryOptions(environmentId, id, {
          cursor,
          generation: first.dataUpdatedAt,
        }),
      ),
    ),
  })

  let offset = 0
  const servers = []
  const denied = []
  for (const { id, first, cursors, scopeLost } of chains) {
    const following = continuation.slice(offset, offset + cursors.length)
    offset += cursors.length
    const last = following.at(-1)
    const continuationDenied = zoneReadUnavailable(last?.error)
    if (continuationDenied) denied.push(id)
    const readable = !scopeLost && !continuationDenied
    const rows = new Map<string, Zone>()
    for (const page of readable ? [first, ...following] : []) {
      for (const zone of page.data?.items ?? []) rows.set(zone.id, zone)
    }
    const next = readable ? (last ?? first).data?.next_cursor : undefined
    const repeated = Boolean(next && cursors.includes(next))
    const rejected = isApiError(last?.error) && last.error.kind === 'validation'
    const pagination: ZonePagination = {
      hasMore: readable && Boolean(next || last?.isError || last?.isPending),
      pending: first.isFetching || Boolean(last?.isFetching),
      error: repeated || Boolean(last?.isError),
      ...(last?.isError
        ? {
            restart: () => {
              void first.refetch()
            },
          }
        : {}),
      loadMore: () => {
        if (!readable || first.isFetching || last?.isFetching) return
        if (repeated || rejected || first.isError) {
          void first.refetch()
        } else if (last?.isError) {
          void last.refetch()
        } else if (next) {
          setRequested((current) => {
            const active = current.scope === scope ? current.chains : {}
            const chain = active[id]
            const previous =
              chain?.generation === first.dataUpdatedAt ? chain.cursors : []
            if (previous.includes(next)) return current
            return {
              scope,
              chains: {
                ...active,
                [id]: {
                  generation: first.dataUpdatedAt,
                  cursors: [...previous, next],
                },
              },
            }
          })
        }
      },
    }
    servers.push({
      id,
      first,
      readable,
      items: [...rows.values()],
      pagination,
    })
  }

  // A continuation can discover that an earlier page no longer has the same
  // authorization. Drop the cached first page and re-evaluate the scope once.
  const deniedConnections = denied.join(',')
  useEffect(() => {
    if (!deniedConnections) return
    for (const id of deniedConnections.split(','))
      void client.resetQueries({
        queryKey: queryKeys.zones.all(environmentId, id),
        exact: true,
      })
  }, [client, deniedConnections, environmentId])

  return servers
}

export function combineZonePagination(pages: ZonePagination[]): ZonePagination {
  const available = pages.filter((page) => page.hasMore)
  const failed = available.filter((page) => page.error)
  return {
    hasMore: available.length > 0,
    pending: available.some((page) => page.pending),
    error: failed.length > 0,
    ...(failed.some((page) => page.restart)
      ? { restart: () => failed.forEach((page) => page.restart?.()) }
      : {}),
    loadMore: () => available.forEach((page) => page.loadMore()),
  }
}
