import { parentKey } from '@/lib/resources'
import { isReadDenied } from '@/lib/api/errors'
import * as generated from '@/lib/api/openapi.gen'
import { queryKeys } from '@/lib/query/query-keys'
import {
  queryOptions,
  useInfiniteQuery,
  type QueryClient,
} from '@tanstack/react-query'
import {
  auditChoiceQueryParams,
  auditQueryParams,
  listAuditFilterChoices,
  type AuditChoiceDimension,
  type AuditFilters,
} from './api'
import { auditChoiceContext, collectAuditChoices } from './filter-choices'

export function useParentAudit(
  environmentId: string,
  parent: generated.ResourceParent,
  filters: Omit<AuditFilters, 'parent'> = {},
) {
  const params = auditQueryParams(filters)
  return generated.useListParentAuditEvents(
    environmentId,
    parentKey(parent),
    params,
    {
      query: {
        queryKey: queryKeys.audit.parent(environmentId, parent, params),
        meta: { discardOnDenied: true },
        enabled: Boolean(environmentId && parent.id),
        staleTime: 5_000,
      },
    },
  )
}

export function useEnvironmentAudit(
  environmentId: string,
  filters: AuditFilters = {},
  options?: { refetchInterval?: number | false },
) {
  const params = auditQueryParams(filters)
  return generated.useListAuditEvents(environmentId, params, {
    query: {
      queryKey: queryKeys.audit.environment(environmentId, params),
      meta: {
        discardOnDenied: true,
        overviewEnvironment:
          filters.parent || filters.itemId ? undefined : environmentId,
      },
      enabled: Boolean(environmentId),
      staleTime: 5_000,
      ...(options?.refetchInterval !== undefined
        ? {
            refetchInterval: (query) =>
              isReadDenied(query.state.error)
                ? false
                : (options.refetchInterval ?? false),
          }
        : {}),
    },
  })
}

export const environmentAuditTrailQueryOptions = (
  environmentId: string,
  filters: AuditFilters = {},
) =>
  generated.getListAuditEventsInfiniteQueryOptions(
    environmentId,
    auditQueryParams(filters),
    {
      query: {
        queryKey: queryKeys.audit.environmentTrail(
          environmentId,
          auditQueryParams(filters),
        ),
        initialPageParam: undefined,
        getNextPageParam: (page) => page.next_cursor ?? undefined,
        enabled: Boolean(environmentId),
        staleTime: 5_000,
      },
    },
  )

export function useEnvironmentAuditTrail(
  environmentId: string,
  filters: AuditFilters = {},
) {
  return useInfiniteQuery(
    environmentAuditTrailQueryOptions(environmentId, filters),
  )
}

/** Invalidate event lists and choice catalogs without evicting other resources. */
export function invalidateAuditQueries(client: QueryClient): Promise<void> {
  return client
    .invalidateQueries({
      predicate: ({ queryKey }) => {
        if (queryKey[0] !== 'environments') return false
        return (
          queryKey[2] === 'audit-events' ||
          (queryKey[2] === 'parents' && queryKey[4] === 'audit-events')
        )
      },
    })
    .then(() => undefined)
}

export const auditFilterChoiceQueryOptions = (
  environmentId: string,
  dimension: AuditChoiceDimension,
  filters: AuditFilters = {},
) => {
  const context = auditChoiceContext(filters, dimension)
  return queryOptions({
    queryKey: [
      ...queryKeys.audit.all(environmentId),
      'filter-choices',
      dimension,
      auditChoiceQueryParams(context),
    ],
    queryFn: ({ signal }) =>
      collectAuditChoices(
        (cursor) =>
          listAuditFilterChoices(
            environmentId,
            dimension,
            context,
            cursor,
            signal,
          ),
        signal,
      ),
    enabled: Boolean(environmentId),
    staleTime: 15_000,
  })
}
