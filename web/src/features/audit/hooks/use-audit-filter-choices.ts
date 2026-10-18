import { useQueries } from '@tanstack/react-query'
import { useState } from 'react'
import { auditFilterChoiceQueryOptions } from '../queries'

import { type AuditChoiceDimension, type AuditFilters } from '../api'

const noOpenedDimensions: ReadonlySet<AuditChoiceDimension> = new Set()

export function useAuditFilterChoices(
  environmentId: string,
  filters: AuditFilters,
) {
  const dimensions = ['actor', 'action', 'server', 'status'] as const
  const [opened, setOpened] = useState(() => ({
    environmentId,
    dimensions: new Set<AuditChoiceDimension>(),
  }))
  const openedDimensions =
    opened.environmentId === environmentId
      ? opened.dimensions
      : noOpenedDimensions
  const selected = {
    actor: Boolean(filters.actor || filters.actorKind),
    action: Boolean(filters.action),
    server: Boolean(filters.serverId),
    status: Boolean(filters.status),
  }
  const requested = dimensions.map(
    (dimension) => selected[dimension] || openedDimensions.has(dimension),
  )
  const results = useQueries({
    queries: dimensions.map((dimension, index) => ({
      ...auditFilterChoiceQueryOptions(environmentId, dimension, filters),
      enabled: Boolean(environmentId && requested[index]),
    })),
  })
  const [actor, action, server, status] = results
  const loadedResults = results.filter((_, index) => requested[index])
  return {
    actor,
    action,
    server,
    status,
    failed: loadedResults.some((query) => query.isError),
    error: loadedResults.find((query) => query.isError)?.error,
    retry: () =>
      Promise.all(
        loadedResults
          .filter((query) => query.isError)
          .map((query) => query.refetch()),
      ),
    load: (dimension: AuditChoiceDimension) =>
      setOpened((previous) => {
        const openedDimensions =
          previous.environmentId === environmentId
            ? previous.dimensions
            : new Set<AuditChoiceDimension>()
        if (openedDimensions.has(dimension)) return previous
        return {
          environmentId,
          dimensions: new Set([...openedDimensions, dimension]),
        }
      }),
  }
}
