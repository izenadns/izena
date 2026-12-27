import { downloadFile } from '@/lib/download'
import { product } from '@/lib/product'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import { hashKey } from '@tanstack/react-query'
import {
  type OnChangeFn,
  type PaginationState,
  useTable,
} from '@tanstack/react-table'
import { useMemo, useState } from 'react'

import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import { Button } from '@/components/ui/button'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { isApiError } from '@/lib/api/errors'
import { parsePageSize } from '@/lib/routing/table-search'
import type { AuditEvent, AuditFilters } from '../api'
import { auditColumns, auditTableFeatures } from '../components/audit-columns'
import { AuditFilterNotice } from '../components/audit-filter-notice'
import { DataTable } from '@/components/collections/data-table'
import { createAuditCsv } from '../csv'
import {
  actorChoiceValue,
  actorFilters,
  auditChoiceOptions,
  isAuditParent,
} from '../filter-choices'
import { useAuditFilterChoices } from '../hooks/use-audit-filter-choices'
import {
  environmentAuditTrailQueryOptions,
  useEnvironmentAuditTrail,
} from '../queries'
import type { EnvironmentAuditSearch } from '../search'

type EnvironmentAuditPageProps = {
  environmentId: string
  search: EnvironmentAuditSearch
  onSearchChange: (search: EnvironmentAuditSearch) => Promise<void>
}

function exportCsv(environmentName: string, rows: readonly AuditEvent[]) {
  const blob = new Blob([createAuditCsv(rows)], {
    type: 'text/csv;charset=utf-8',
  })
  const filename = environmentName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
  downloadFile(blob, `${product.slug}-audit-${filename || 'environment'}.csv`)
}

export function EnvironmentAuditPage({
  environmentId,
  search,
  onSearchChange,
}: EnvironmentAuditPageProps) {
  const catalog = useEnvironmentCatalog()
  const environment = catalog.data?.items.find(
    (candidate) => candidate.id === environmentId,
  )
  const debouncedQuery = useDebouncedValue(search.q?.trim() ?? '', 300)
  const pageSize = parsePageSize(search.pageSize)
  const filters: AuditFilters = {
    ...actorFilters(search.actor, search.actor_kind),
    ...(search.parent && isAuditParent(search.parent)
      ? { parent: search.parent.toLowerCase() }
      : {}),
    ...(search.action ? { action: search.action } : {}),
    ...(search.item_id ? { itemId: search.item_id } : {}),
    ...(search.status ? { status: search.status } : {}),
    ...(debouncedQuery ? { query: debouncedQuery } : {}),
    limit: pageSize,
  }
  const itemLabel = product.audit?.itemLabel ?? 'item'
  const parentLabel = product.audit?.parentLabel ?? 'Parent'
  const choices = useAuditFilterChoices(environmentId, filters)
  const actorValue = actorChoiceValue(
    actorFilters(search.actor, search.actor_kind),
  )
  const auditQuery = useEnvironmentAuditTrail(environmentId, filters)
  const pageData = auditQuery.data?.pages
  const pages = useMemo(() => pageData ?? [], [pageData])
  const pageCount = pages.findLastIndex((page) => page.items.length > 0) + 1
  const lastPageIndex = Math.max(0, pageCount - 1)
  const nextPageUnavailable =
    pages.length > 0 &&
    auditQuery.isFetchNextPageError &&
    isApiError(auditQuery.error) &&
    auditQuery.error.kind === 'transient'
  const resultsError = auditQuery.isError && !nextPageUnavailable
  const resultsAvailable = !auditQuery.isPending && !resultsError
  const events = useMemo(() => pages.flatMap((page) => page.items), [pages])
  const queryHash = hashKey(
    environmentAuditTrailQueryOptions(environmentId, filters).queryKey,
  )
  const [pagination, setPagination] = useState<
    PaginationState & { queryHash: string }
  >({
    queryHash,
    pageIndex: 0,
    pageSize,
  })
  if (pagination.queryHash !== queryHash) {
    setPagination({ queryHash, pageIndex: 0, pageSize })
  } else if (pagination.pageIndex > lastPageIndex) {
    setPagination({ ...pagination, pageIndex: lastPageIndex })
  }
  const { pageIndex } = pagination
  const currentPage = pages[pageIndex]
  const rows = currentPage?.items ?? []
  const precedingEventCount = pages
    .slice(0, pageIndex)
    .reduce((count, page) => count + page.items.length, 0)
  const changePagination: OnChangeFn<PaginationState> = (updater) => {
    setPagination((current) => {
      if (current.queryHash !== queryHash) return current
      const next = typeof updater === 'function' ? updater(current) : updater
      return { ...next, queryHash }
    })
  }
  const table = useTable({
    features: auditTableFeatures,
    data: rows,
    columns: auditColumns,
    getRowId: (event) => event.id,
    manualPagination: true,
    pageCount: auditQuery.hasNextPage ? -1 : pageCount,
    onPaginationChange: changePagination,
    state: { pagination },
  })

  const loadNextPage = async () => {
    if (!auditQuery.hasNextPage || auditQuery.isFetchingNextPage) return
    const nextIndex = pages.length
    const result = await auditQuery.fetchNextPage()
    if (!result.isError)
      changePagination((current) => ({ ...current, pageIndex: nextIndex }))
  }
  const nextPage = () => {
    if (pageIndex + 1 < pageCount) table.nextPage()
    else void loadNextPage()
  }

  const setFilter = (key: 'action' | 'parent' | 'status', value: string) => {
    const normalized = value === 'all' || value === '' ? undefined : value
    const next: EnvironmentAuditSearch = {
      ...search,
      [key]: normalized,
    }
    if (key === 'parent') {
      delete next.item_id
    }
    void onSearchChange(next)
  }
  const clearItemFilter = () => {
    const next = { ...search }
    delete next.item_id
    void onSearchChange(next)
  }
  const setPageSize = (nextPageSize: number) => {
    void onSearchChange({ ...search, pageSize: nextPageSize })
  }
  const clearFilters = () => {
    table.setPageIndex(0)
    void onSearchChange(
      search.pageSize === undefined ? {} : { pageSize: search.pageSize },
    )
  }
  const hasFilters = Boolean(
    search.actor ||
    search.actor_kind ||
    search.action ||
    search.parent ||
    search.item_id ||
    search.status ||
    search.q,
  )

  const selectActor = (value: string) => {
    const next = actorFilters(value === 'all' ? undefined : value)
    const updated = { ...search }
    delete updated.actor
    delete updated.actor_kind
    if (next.actor) updated.actor = next.actor
    if (next.actorKind) updated.actor_kind = next.actorKind
    void onSearchChange(updated)
  }
  const choiceOptions = (
    dimension: 'actor' | 'action' | 'parent' | 'status',
    selected: string,
    label: string,
  ) =>
    auditChoiceOptions(
      choices[dimension]?.data ?? [],
      dimension,
      selected,
      choices[dimension]?.isFetching ? 'Loading choices…' : label,
    )

  if (
    resultsError &&
    !auditQuery.isFetchNextPageError &&
    isApiError(auditQuery.error) &&
    auditQuery.error.status === 403
  ) {
    return <ForbiddenState />
  }

  return (
    <PageViewport>
      <DataPageShell
        title="Audit trail"
        actions={
          <>
            <Button
              variant="outline"
              disabled={!resultsAvailable}
              onClick={() =>
                exportCsv(environment?.name ?? environmentId, events)
              }
            >
              Export loaded events
            </Button>
          </>
        }
        notices={
          <>
            {search.item_id ? (
              <div className="border-border bg-surface-muted px-page-gutter flex flex-wrap items-center justify-between gap-2 border-b py-2.5 text-[12px]">
                <span className="text-text-muted">
                  Filtered to {itemLabel}{' '}
                  <span className="mono text-foreground font-medium">
                    {search.item_id}
                  </span>
                </span>
                <Button
                  variant="outline"
                  size="compact"
                  onClick={clearItemFilter}
                >
                  Clear {itemLabel} filter
                </Button>
              </div>
            ) : null}
            <AuditFilterNotice
              failed={choices.failed}
              error={choices.error}
              retry={choices.retry}
            />
            {nextPageUnavailable ? (
              <div className="px-page-gutter pt-4">
                <MutationErrorAlert
                  failed
                  error={auditQuery.error}
                  title="Next audit page could not be loaded"
                  fallback="The next page is unavailable. Retry to continue reading."
                />
                <Button
                  variant="outline"
                  disabled={auditQuery.isFetchingNextPage}
                  onClick={() => void loadNextPage()}
                >
                  Retry next page
                </Button>
              </div>
            ) : null}
          </>
        }
        filters={[
          {
            id: 'environment-audit-actor',
            label: 'Actor',
            type: 'select',
            value: actorValue,
            options: choiceOptions('actor', actorValue, 'All actors'),
            disabled: Boolean(choices.actor?.isError),
            onValueChange: selectActor,
            onOpenChange: (open) => {
              if (open) choices.load('actor')
            },
          },
          {
            id: 'environment-audit-action',
            label: 'Action',
            type: 'select',
            value: search.action ?? 'all',
            options: choiceOptions(
              'action',
              search.action ?? 'all',
              'All actions',
            ),
            disabled: Boolean(choices.action?.isError),
            onValueChange: (value) => setFilter('action', value),
            onOpenChange: (open) => {
              if (open) choices.load('action')
            },
          },
          {
            id: 'environment-audit-parent',
            label: parentLabel,
            type: 'select',
            value: search.parent ?? 'all',
            options: choiceOptions(
              'parent',
              search.parent ?? 'all',
              `All ${parentLabel.toLowerCase()}s`,
            ),
            disabled: Boolean(choices.parent?.isError),
            onValueChange: (value) => setFilter('parent', value),
            onOpenChange: (open) => {
              if (open) choices.load('parent')
            },
          },
          {
            id: 'environment-audit-status',
            label: 'Result',
            type: 'select',
            value: search.status ?? 'all',
            options: choiceOptions(
              'status',
              search.status ?? 'all',
              'Any result',
            ),
            disabled: Boolean(choices.status?.isError),
            onValueChange: (value) => setFilter('status', value),
            onOpenChange: (open) => {
              if (open) choices.load('status')
            },
          },
          {
            id: 'environment-audit-resource',
            label: 'Resource',
            type: 'text',
            value: search.q ?? '',
            placeholder: 'match resource or detail…',
            onValueChange: (value) => {
              const next = { ...search }
              if (value) next.q = value
              else delete next.q
              return onSearchChange(next)
            },
          },
        ]}
        pagination={{
          pageSize,
          pageSizeId: 'environment-audit-page-size',
          onPageSizeChange: setPageSize,
          clearFiltersDisabled: !hasFilters && pageIndex === 0,
          onClearFilters: clearFilters,
          summary: auditQuery.isPending ? (
            'Loading events…'
          ) : resultsError ? (
            'Events unavailable'
          ) : rows.length === 0 ? (
            'No events'
          ) : (
            <>
              Showing {precedingEventCount + 1}–
              {precedingEventCount + rows.length} of {events.length}
              {auditQuery.hasNextPage ? '+' : ''}
            </>
          ),
          canPrevious: resultsAvailable && table.getCanPreviousPage(),
          canNext: resultsAvailable && table.getCanNextPage(),
          pending: auditQuery.isPending || auditQuery.isFetchingNextPage,
          onPrevious: () => table.previousPage(),
          onNext: nextPage,
        }}
      >
        {auditQuery.isPending ? (
          <LoadingState title="Loading audit trail…" />
        ) : resultsError ? (
          <ErrorState
            title="Audit trail is unavailable"
            description={
              isApiError(auditQuery.error)
                ? auditQuery.error.message
                : 'The audit service did not return events.'
            }
            retry={() => void auditQuery.refetch()}
          />
        ) : rows.length > 0 ? (
          <DataTable table={table} scrollParent sticky />
        ) : (
          <div className="page-message">
            No events match the current filters.
          </div>
        )}
      </DataPageShell>
    </PageViewport>
  )
}
