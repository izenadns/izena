import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState } from '@/components/feedback/error-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import { StatusMark } from '@/components/feedback/status-mark'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import { TableActions } from '@/components/ui/table'
import { useSystemAdminCapability } from '@/features/auth/queries'
import { EnvironmentFormSheet } from '@/features/environments/components/environment-form-sheet'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import type { EnvironmentSearch } from '@/features/environments/search'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { ApiError, isApiError } from '@/lib/api/errors'
import { formatDate } from '@/lib/format/date'
import { tablePagination } from '@/lib/routing/table-search'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import {
  createColumnHelper,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useEffect, useMemo, useState } from 'react'
import type { Environment } from '../api'
import { NoEnvironmentsState } from '../components/no-environments-state'
import {
  readRememberedEnvironment,
  resolveEnvironmentSelection,
} from '../context'
import { environmentsQueryOptions, useDeleteEnvironment } from '../queries'

const tableFeatureSet = tableFeatures({
  rowPaginationFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
})

const environmentColumn = createColumnHelper<
  typeof tableFeatureSet,
  Environment
>()

function formatEnvironmentDate(value: string): string {
  return Number.isNaN(Date.parse(value)) ? 'Unknown date' : formatDate(value)
}

export function EnvironmentLandingPage({
  search: view,
  onSearchChange,
}: {
  search: EnvironmentSearch
  onSearchChange: (patch: Partial<EnvironmentSearch>) => void
}) {
  const search = view.q
  const debouncedSearch = useDebouncedValue(search.trim(), 300)
  const pagination = tablePagination(view)
  const { pageSize } = pagination
  const offset = pagination.pageIndex * pageSize
  const [form, setForm] = useState<Environment | 'create' | null>(null)
  const [removing, setRemoving] = useState<Environment | null>(null)

  const environmentsQuery = useQuery({
    ...environmentsQueryOptions({
      search: debouncedSearch,
      limit: pageSize,
      offset,
    }),
    placeholderData: keepPreviousData,
  })
  const canCreate = useSystemAdminCapability()
  const remove = useDeleteEnvironment()
  const catalog = useEnvironmentCatalog()
  const selectedEnvironmentId = resolveEnvironmentSelection(
    catalog.data?.items ?? [],
    undefined,
    readRememberedEnvironment(),
  )
  const rows = useMemo(
    () => environmentsQuery.data?.items ?? [],
    [environmentsQuery.data?.items],
  )
  const total = environmentsQuery.data?.total ?? 0
  const hasManagementActions = rows.some(
    ({ role }) => role === 'owner' || role === 'admin',
  )
  const columns = useMemo(
    () =>
      environmentColumn.columns([
        environmentColumn.accessor('name', {
          header: 'Environment',
          cell: ({ row, getValue }) => (
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-semibold">{getValue()}</span>
              {row.original.id === selectedEnvironmentId ? (
                <StatusMark label="current environment" tone="primary" />
              ) : null}
            </div>
          ),
        }),
        environmentColumn.accessor('role', {
          header: 'Role',
          cell: ({ getValue }) => {
            const role = getValue()
            return role ? <Badge>{role}</Badge> : 'Scoped access'
          },
          meta: {
            head: { align: 'right' },
            cell: { align: 'right' },
            width: 'intrinsic',
          },
        }),
        environmentColumn.accessor('created_at', {
          header: 'Created',
          cell: ({ getValue }) => (
            <time dateTime={getValue()} className="whitespace-nowrap">
              {formatEnvironmentDate(getValue())}
            </time>
          ),
          meta: {
            head: { align: 'right' },
            cell: { align: 'right', variant: 'muted-mono' },
            width: 'intrinsic',
          },
        }),
        environmentColumn.accessor('updated_at', {
          header: 'Updated',
          cell: ({ getValue }) => (
            <time dateTime={getValue()} className="whitespace-nowrap">
              {formatEnvironmentDate(getValue())}
            </time>
          ),
          meta: {
            head: { align: 'right' },
            cell: { align: 'right', variant: 'muted-mono' },
            width: 'intrinsic',
          },
        }),
        ...(hasManagementActions
          ? [
              environmentColumn.display({
                id: 'actions',
                cell: ({ row }) => {
                  const environment = row.original
                  const role = environment.role
                  const canManage = role === 'owner' || role === 'admin'
                  const canDelete = role === 'owner'
                  return (
                    <TableActions>
                      {canManage ? (
                        <Button
                          size="compact"
                          variant="outline"
                          onClick={() => setForm(environment)}
                        >
                          Edit
                        </Button>
                      ) : null}
                      {canDelete ? (
                        <Button
                          size="compact"
                          variant="destructive"
                          disabled={remove.isPending}
                          onClick={() => setRemoving(environment)}
                        >
                          Delete
                        </Button>
                      ) : null}
                    </TableActions>
                  )
                },
                meta: {
                  head: { align: 'right', column: 'actions' },
                  cell: { align: 'right' },
                  width: 'intrinsic',
                },
              }),
            ]
          : []),
      ]),
    [selectedEnvironmentId, hasManagementActions, remove.isPending],
  )
  const table = useTable({
    features: tableFeatureSet,
    columns,
    data: rows,
    getRowId: (environment) => environment.id,
    manualPagination: true,
    rowCount: total,
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, pagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
    state: { pagination },
  })
  const lastPageIndex = Math.max(0, table.getPageCount() - 1)
  useEffect(() => {
    if (
      environmentsQuery.isSuccess &&
      !environmentsQuery.isPlaceholderData &&
      pagination.pageIndex > lastPageIndex
    )
      onSearchChange({ page: lastPageIndex + 1 })
  }, [
    environmentsQuery.isSuccess,
    environmentsQuery.isPlaceholderData,
    pagination.pageIndex,
    lastPageIndex,
    onSearchChange,
  ])

  const content = environmentsQuery.isPending ? (
    <LoadingState title="Loading environments…" />
  ) : environmentsQuery.isError ? (
    <ErrorState
      title="Environments could not be loaded"
      description={
        isApiError(environmentsQuery.error)
          ? environmentsQuery.error.message
          : 'The environment service could not return environments.'
      }
      retry={() => void environmentsQuery.refetch()}
    />
  ) : total === 0 && !search.trim() && !environmentsQuery.isFetching ? (
    <NoEnvironmentsState
      canCreate={canCreate}
      actions={
        <Button onClick={() => setForm('create')}>Create environment</Button>
      }
    />
  ) : (
    <PageViewport>
      <DataPageShell
        title="Environments"
        actions={
          canCreate ? (
            <Button onClick={() => setForm('create')}>
              Create environment
            </Button>
          ) : undefined
        }
        filters={[
          {
            id: 'environment-search',
            label: 'Search',
            type: 'text',
            value: search,
            onValueChange: (value) => {
              onSearchChange({ q: value, page: 1 })
            },
            placeholder: 'environment name…',
            span: 'two',
          },
        ]}
        pagination={{
          pageSize,
          pageSizeId: 'environment-page-size',
          onPageSizeChange: (nextPageSize) => {
            onSearchChange({ pageSize: nextPageSize, page: 1 })
          },
          clearFiltersDisabled: !search && offset === 0,
          onClearFilters: () => {
            onSearchChange({ q: '', page: 1 })
          },
          summary:
            rows.length === 0
              ? search
                ? 'No matching environments'
                : 'No environments'
              : `Showing ${offset + 1}–${Math.min(offset + rows.length, total)} of ${total}`,
          canPrevious: table.getCanPreviousPage(),
          canNext: table.getCanNextPage(),
          pending: environmentsQuery.isFetching,
          onPrevious: () => table.previousPage(),
          onNext: () => table.nextPage(),
        }}
      >
        {rows.length === 0 ? (
          <OperationalEmptyState
            title={
              search
                ? 'No environments match this search'
                : 'No environments configured'
            }
            description={
              !search && !canCreate
                ? 'Ask a system administrator to create the first environment.'
                : undefined
            }
            actions={
              !search && canCreate ? (
                <Button onClick={() => setForm('create')}>
                  Create environment
                </Button>
              ) : undefined
            }
          />
        ) : (
          <DataTable
            table={table}
            scrollParent
            sticky
            aria-label="Environments"
          />
        )}
      </DataPageShell>
    </PageViewport>
  )

  if (
    isApiError(environmentsQuery.error) &&
    environmentsQuery.error.status === 403
  )
    return content

  return (
    <>
      {content}
      {form ? (
        <EnvironmentFormSheet
          environment={form === 'create' ? undefined : form}
          onClose={() => setForm(null)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(removing)}
        onOpenChange={(open) => {
          if (!open && !remove.isPending) {
            remove.reset()
            setRemoving(null)
          }
        }}
        title={`Delete ${removing?.name ?? 'environment'}?`}
        content="This removes the environment metadata and access grants from Izena. PowerDNS connections and DNS zones are never modified by this operation."
        confirmLabel="Delete environment"
        pendingLabel="Deleting…"
        pending={remove.isPending}
        error={
          remove.isError
            ? remove.error instanceof ApiError
              ? remove.error.message
              : 'The environment could not be deleted.'
            : undefined
        }
        onConfirm={() => {
          if (!removing) return
          return remove.mutateAsync({ environmentId: removing.id }).then(() => {
            remove.reset()
            setRemoving(null)
          })
        }}
      />
    </>
  )
}
