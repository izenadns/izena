import { distinguishById } from '@/components/forms/disambiguate-option-labels'
import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState, RefreshError } from '@/components/feedback/error-state'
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
import { accessError } from '@/features/access/mutation-error'
import { useSystemAccess } from '@/features/auth/queries'
import { EnvironmentFormSheet } from '@/features/environments/components/environment-form-sheet'
import { SelectedEnvironmentContext } from '@/contexts/selected-environment'
import type { EnvironmentSearch } from '@/features/environments/search'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { isApiError } from '@/lib/api/errors'
import { formatDate } from '@/lib/format/date'
import {
  directorySearchError,
  tablePagination,
} from '@/lib/routing/table-search'
import {
  createColumnHelper,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useContext, useEffect, useMemo, useState } from 'react'
import type { Environment } from '../api'
import { NoEnvironmentsState } from '../components/no-environments-state'
import { useDeleteEnvironment, useEnvironmentDirectory } from '../queries'

const tableFeatureSet = tableFeatures({
  rowPaginationFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
})

const environmentColumn = createColumnHelper<
  typeof tableFeatureSet,
  Environment & { displayName: string; selected: boolean; pending: boolean }
>()

function nameWithId(name: string, id: string) {
  return `${name} · ${id}`
}

function formatEnvironmentDate(value: string): string {
  return Number.isNaN(Date.parse(value)) ? 'Unknown date' : formatDate(value)
}

export function EnvironmentLandingPage({
  search: view,
  onSearchChange,
}: {
  search: EnvironmentSearch
  onSearchChange: (patch: Partial<EnvironmentSearch>) => Promise<void>
}) {
  const search = view.q
  const debouncedSearch = useDebouncedValue(search.trim(), 300)
  const searchError = directorySearchError(debouncedSearch)
  const pagination = tablePagination(view)
  const { pageSize } = pagination
  const offset = pagination.pageIndex * pageSize
  const [form, setForm] = useState<Environment | 'create' | null>(null)
  const [removing, setRemoving] = useState<Pick<
    Environment,
    'id' | 'name'
  > | null>(null)
  const { page: environmentsQuery, catalog } = useEnvironmentDirectory(
    { search: debouncedSearch, limit: pageSize, offset },
    !searchError,
  )
  const access = useSystemAccess()
  const canCreate = access.isSystemAdmin
  const remove = useDeleteEnvironment()
  const { reset: resetRemoval } = remove
  const selectedEnvironmentId = useContext(SelectedEnvironmentContext)
  const { data } = environmentsQuery
  const total = data?.total ?? 0
  const current =
    environmentsQuery.isSuccess && !environmentsQuery.isPlaceholderData
  const partial = debouncedSearch !== '' || total > (data?.items.length ?? 0)
  // During a refresh the old page supplies positions only. The new catalog
  // decides which of those rows and roles can still be displayed.
  const rows = useMemo(() => {
    const items = data?.items ?? []
    const byId = new Map(catalog?.items.map((item) => [item.id, item]))
    if (current) for (const item of items) byId.set(item.id, item)
    const label =
      !catalog && partial
        ? nameWithId
        : distinguishById(Array.from(byId.values(), (item) => item.name))
    return items.flatMap(({ id }) => {
      const item = byId.get(id)
      if (!item) return []
      return [
        {
          ...item,
          displayName: label(item.name, id),
          selected: id === selectedEnvironmentId,
          pending: !current,
        },
      ]
    })
  }, [catalog, current, data?.items, partial, selectedEnvironmentId])
  const hasManagementActions = rows.some(
    ({ role }) => role === 'owner' || role === 'admin',
  )
  const columns = useMemo(
    () =>
      environmentColumn.columns([
        environmentColumn.accessor('name', {
          header: 'Environment',
          cell: ({ row }) => (
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-semibold">{row.original.displayName}</span>
              {row.original.selected ? (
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
                          aria-disabled={environment.pending}
                          onClick={() => {
                            if (!environment.pending) setForm(environment)
                          }}
                        >
                          Edit
                        </Button>
                      ) : null}
                      {canDelete ? (
                        <Button
                          size="compact"
                          variant="destructive"
                          disabled={remove.isPending}
                          aria-disabled={
                            environment.pending || remove.isPending
                          }
                          onClick={() => {
                            if (environment.pending) return
                            resetRemoval()
                            setRemoving({
                              id: environment.id,
                              name: environment.displayName,
                            })
                          }}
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
    [hasManagementActions, remove.isPending, resetRemoval],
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
      void onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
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
      void onSearchChange({ page: lastPageIndex + 1 })
  }, [
    environmentsQuery.isSuccess,
    environmentsQuery.isPlaceholderData,
    pagination.pageIndex,
    lastPageIndex,
    onSearchChange,
  ])

  const content = environmentsQuery.isError ? (
    <ErrorState
      title="Environments could not be loaded"
      description={
        isApiError(environmentsQuery.error)
          ? environmentsQuery.error.message
          : 'The environment service could not return environments.'
      }
      retry={() => void environmentsQuery.refetch()}
    />
  ) : environmentsQuery.isSuccess &&
    total === 0 &&
    !search.trim() &&
    !debouncedSearch &&
    (current || catalog?.items.length === 0) ? (
    <NoEnvironmentsState
      access={access}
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
            invalid: Boolean(searchError),
            label: 'Search',
            type: 'text',
            value: search,
            onValueChange: (value) => onSearchChange({ q: value, page: 1 }),
            placeholder: 'environment name…',
            span: 'two',
          },
        ]}
        pagination={{
          pageSize,
          pageSizeId: 'environment-page-size',
          onPageSizeChange: (nextPageSize) => {
            void onSearchChange({ pageSize: nextPageSize, page: 1 })
          },
          clearFiltersDisabled: !search && offset === 0,
          onClearFilters: () => {
            void onSearchChange({ q: '', page: 1 })
          },
          summary: !current
            ? null
            : rows.length === 0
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
        {searchError ? (
          <p role="alert" className="page-message">
            {searchError}
          </p>
        ) : !current && !rows.length ? (
          <LoadingState title="Loading environments…" />
        ) : rows.length === 0 ? (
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

  const denied =
    isApiError(environmentsQuery.error) &&
    environmentsQuery.error.status === 403
  const refresh = form === 'create' ? access.capability : environmentsQuery
  const refreshError = refresh.isError ? (
    <RefreshError
      pending={refresh.isFetching}
      retry={() => void refresh.refetch()}
    />
  ) : null
  const rolesKnown =
    current || (environmentsQuery.isPlaceholderData && catalog !== undefined)
  if (form === 'create') {
    if (access.denied || denied) setForm(null)
  } else if (form) {
    const target =
      rows.find(({ id }) => id === form.id) ??
      (partial ? catalog?.items.find(({ id }) => id === form.id) : undefined)
    if (
      denied ||
      (rolesKnown && target?.role !== 'owner' && target?.role !== 'admin')
    )
      setForm(null)
  }
  const deleteError = accessError(remove.error, 'Request failed')
  const canDeleteTarget = rows.some(
    ({ id, role, displayName }) =>
      id === removing?.id && role === 'owner' && displayName === removing.name,
  )
  // A refresh can remove the row before the deletion outcome arrives.
  if (removing && (denied || (rolesKnown && !canDeleteTarget && remove.isIdle)))
    setRemoving(null)
  if (denied) return content

  return (
    <>
      {content}
      {form ? (
        <EnvironmentFormSheet
          environment={form === 'create' ? undefined : form}
          readOnly={form === 'create' ? !canCreate : !current}
          refreshError={refreshError}
          onClose={() => setForm(null)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(removing)}
        confirmDisabled={
          !current || !canDeleteTarget || remove.error?.kind === 'transient'
        }
        onOpenChange={(open) => {
          if (!open) setRemoving(null)
        }}
        title={`Delete ${removing?.name ?? 'environment'}?`}
        content="This removes the environment metadata and access grants from Izena. DNS zones stay with their providers."
        confirmLabel="Delete environment"
        pendingLabel="Deleting…"
        pending={remove.isPending}
        errorTitle={deleteError.title}
        error={
          remove.isError ? (
            <>
              {deleteError.error?.message ?? deleteError.fallback}
              {refreshError}
            </>
          ) : (
            refreshError
          )
        }
        onConfirm={() => {
          if (!removing) return
          return remove
            .mutateAsync({ environmentId: removing.id })
            .then(() => setRemoving(null))
        }}
      />
    </>
  )
}
