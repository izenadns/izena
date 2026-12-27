import { serverParent } from '@/features/servers/server-parent'
import { useQueries, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { isApiError, isReadDenied } from '@/lib/api/errors'
import { queryKeys } from '@/lib/query/query-keys'
import type { Server } from '@/features/servers/api'

import { zonesQueryOptions } from '../queries'
import type { Zone } from '../api'

export type ZonePagination = {
  hasMore: boolean
  pending: boolean
  error: boolean
  loadMore: () => void
  restart?: () => void
}

type PageChain = { generation: string; cursors: string[] }

/** Keep each connection's cursor chain independent and restart it on refresh. */
export function useZonePages(
  environmentId: string,
  registrations: Pick<Server, 'id' | 'scope_revision' | 'inventory_revision'>[],
) {
  const client = useQueryClient()
  const scope = environmentId
  const [requested, setRequested] = useState<{
    scope: string
    chains: Record<string, PageChain>
  }>({ scope, chains: {} })
  if (requested.scope !== scope) setRequested({ scope, chains: {} })

  const initial = useQueries({
    queries: registrations.map(({ id }) =>
      zonesQueryOptions(environmentId, id),
    ),
  })
  const chains = registrations.map(
    ({ id, scope_revision, inventory_revision }, index) => {
      const first = initial[index]!
      const generation = JSON.stringify([
        first.dataUpdatedAt,
        scope_revision,
        inventory_revision,
      ])
      const chain = requested.scope === scope ? requested.chains[id] : undefined
      const scopeLost = isReadDenied(first.error)
      return {
        id,
        first,
        generation,
        scopeLost,
        // A reloaded first page establishes a new continuation chain, even if its rows match.
        cursors:
          !scopeLost && chain?.generation === generation ? chain.cursors : [],
      }
    },
  )
  const continuation = useQueries({
    queries: chains.flatMap(({ id, generation, cursors }) =>
      cursors.map((cursor) =>
        zonesQueryOptions(environmentId, id, {
          cursor,
          generation,
        }),
      ),
    ),
  })

  let offset = 0
  const servers = []
  const restarts = []
  const denied = []
  for (const { id, first, generation, cursors, scopeLost } of chains) {
    const following = continuation.slice(offset, offset + cursors.length)
    offset += cursors.length
    const last = following.at(-1)
    const continuationDenied = isReadDenied(last?.error)
    const restartRequired =
      continuationDenied ||
      (isApiError(last?.error) && last.error.status === 409)
    if (restartRequired) restarts.push(id)
    if (scopeLost || continuationDenied) denied.push(id)
    const readable = !scopeLost && !restartRequired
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
              chain?.generation === generation ? chain.cursors : []
            if (previous.includes(next)) return current
            return {
              scope,
              chains: {
                ...active,
                [id]: {
                  generation,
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

  // A lost route or access scope invalidates only this traversal. Never
  // combine an earlier page with a continuation from another endpoint.
  const restartConnections = restarts.join(',')
  useEffect(() => {
    if (!restartConnections) return
    for (const id of restartConnections.split(','))
      void client.resetQueries({
        queryKey: queryKeys.items.all(environmentId, serverParent(id)),
        exact: true,
      })
  }, [client, restartConnections, environmentId])

  const deniedConnections = denied.join(',')
  useEffect(() => {
    if (deniedConnections)
      void client.invalidateQueries({
        queryKey: queryKeys.parents.catalog(environmentId),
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
