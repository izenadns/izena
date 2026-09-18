import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import type { AccessSearch } from '@/features/access/search'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import {
  sortingSearch,
  tablePagination,
  tableSorting,
} from '@/lib/routing/table-search'
import {
  createColumnHelper,
  createPaginatedRowModel,
  createSortedRowModel,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  rowSortingFeature,
  sortFn_text,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useEffect, useMemo, useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState } from '@/components/feedback/error-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import { PrincipalName } from '@/components/data-display/principal-name'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { TableActions } from '@/components/ui/table'
import { useSystemAdminCapability } from '@/features/auth/queries'
import { isApiError } from '@/lib/api/errors'
import type {
  EnvironmentGrant,
  EnvironmentGrantCreateRequest,
  PrincipalKind,
} from '../api'
import {
  useDeleteEnvironmentGrant,
  useEnvironmentGrants,
  useUpdateEnvironmentGrant,
} from '../queries'

import { GrantFormSheet } from '../components/grant-form-sheet'
import { GrantRoleGuide } from '../components/grant-role-guide'
import { grantRoleOptions, kindLabels } from '../grant-draft'

const grantTableFeatures = tableFeatures({
  rowPaginationFeature,
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { text: sortFn_text },
  columnMeta: metaHelper<DataTableColumnMeta>(),
  paginatedRowModel: createPaginatedRowModel(),
})
const grantColumn = createColumnHelper<
  typeof grantTableFeatures,
  EnvironmentGrant
>()

type Role = EnvironmentGrantCreateRequest['role']

export function EnvironmentAccessPage(props: {
  environmentId: string
  search: AccessSearch
  onSearchChange: (patch: Partial<AccessSearch>) => void
}) {
  return <EnvironmentAccessView key={props.environmentId} {...props} />
}
function EnvironmentAccessView({
  environmentId,
  search: view,
  onSearchChange,
}: {
  environmentId: string
  search: AccessSearch
  onSearchChange: (patch: Partial<AccessSearch>) => void
}) {
  const isSystemAdmin = useSystemAdminCapability()
  const catalog = useEnvironmentCatalog()
  const environment = catalog.data?.items.find(({ id }) => id === environmentId)
  const canManageOwners = isSystemAdmin || environment?.role === 'owner'
  const canManageAccess = canManageOwners || environment?.role === 'admin'
  const principalFilter = view.principal
  const sorting = tableSorting(view.sort)
  const pagination = tablePagination(view)
  const { pageIndex, pageSize } = pagination
  const [grantOpen, setGrantOpen] = useState(false)
  const [editGrant, setEditGrant] = useState<EnvironmentGrant | null>(null)
  const [deleteGrant, setDeleteGrant] = useState<EnvironmentGrant | null>(null)
  const grants = useEnvironmentGrants(environmentId)
  const update = useUpdateEnvironmentGrant()
  const remove = useDeleteEnvironmentGrant()
  const { mutateAsync: updateGrant } = update
  const { reset: resetRemove } = remove

  const items = grants.data ?? []
  const filteredItems =
    principalFilter === 'all'
      ? items
      : items.filter((grant) => grant.principal_kind === principalFilter)
  const grantColumns = useMemo(
    () =>
      grantColumn.columns([
        grantColumn.accessor(
          (grant) => grant.principal_name ?? kindLabels[grant.principal_kind],
          {
            id: 'principal',
            sortFn: 'text',
            header: 'Principal',
            cell: ({ row }) => {
              const grant = row.original

              return (
                <PrincipalName
                  kind={grant.principal_kind}
                  detail={grant.principal_email}
                >
                  {grant.principal_name ?? kindLabels[grant.principal_kind]}
                </PrincipalName>
              )
            },
          },
        ),
        grantColumn.accessor('principal_kind', {
          sortFn: 'text',
          header: 'Kind',
          cell: ({ row }) => {
            const grant = row.original

            return kindLabels[grant.principal_kind]
          },
          meta: { cell: { variant: 'muted' } },
        }),
        grantColumn.accessor('role', {
          enableSorting: false,
          header: () => (
            <span className="inline-flex items-center gap-2">
              Role
              <GrantRoleGuide />
            </span>
          ),
          cell: ({ row }) => {
            const grant = row.original

            return canManageAccess &&
              (grant.role !== 'owner' || canManageOwners) ? (
              <Select
                value={grant.role}
                disabled={update.isPending}
                onValueChange={(next) => {
                  const nextRole = next as Role
                  const nextScope =
                    nextRole === 'owner' ? 'all_zones' : grant.scope
                  void updateGrant({
                    environmentId,
                    principalKind: grant.principal_kind,
                    principalId: grant.principal_id,
                    role: grant.role,
                    data: {
                      role: nextRole,
                      scope: nextScope,
                      ...(nextScope === 'selected_zones'
                        ? { zone_targets: grant.zone_targets }
                        : {}),
                    },
                  }).catch(() => undefined)
                }}
              >
                <SelectTrigger
                  width="medium"
                  aria-label={`Role for ${grant.principal_name ?? kindLabels[grant.principal_kind]}`}
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {grantRoleOptions(canManageOwners).map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            ) : (
              <Badge>{grant.role}</Badge>
            )
          },
        }),
        grantColumn.accessor('scope', {
          enableSorting: false,
          header: 'Scope',
          cell: ({ row }) => {
            const grant = row.original

            return (
              <div className="flex flex-wrap items-center gap-2">
                <span className="secondary-note-compact">
                  {grant.scope === 'all_zones'
                    ? 'All zones'
                    : `${grant.zone_targets.length} selected zone${grant.zone_targets.length === 1 ? '' : 's'}`}
                </span>
                {canManageAccess && grant.role !== 'owner' ? (
                  <Button
                    size="compact"
                    variant="outline"
                    disabled={update.isPending}
                    onClick={() => {
                      setEditGrant(grant)
                    }}
                  >
                    {grant.scope === 'selected_zones'
                      ? 'Edit zones'
                      : 'Limit zones'}
                  </Button>
                ) : null}
              </div>
            )
          },
        }),
        ...(canManageAccess
          ? [
              grantColumn.display({
                id: 'actions',
                cell: ({ row }) => {
                  const grant = row.original
                  if (grant.role === 'owner' && !canManageOwners) return null

                  return (
                    <TableActions>
                      <Button
                        size="compact"
                        variant="destructive"
                        disabled={remove.isPending}
                        onClick={() => {
                          resetRemove()
                          setDeleteGrant(grant)
                        }}
                      >
                        Revoke
                      </Button>
                    </TableActions>
                  )
                },
                meta: {
                  head: { align: 'right', column: 'actions' },
                  cell: { align: 'right' },
                },
              }),
            ]
          : []),
      ]),
    [
      canManageAccess,
      canManageOwners,
      environmentId,
      updateGrant,
      update.isPending,
      remove.isPending,
      resetRemove,
    ],
  )
  const table = useTable({
    features: grantTableFeatures,
    columns: grantColumns,
    data: filteredItems,
    getRowId: (grant) =>
      `${grant.principal_kind}:${grant.principal_id}:${grant.role}:${grant.scope}`,
    state: { pagination, sorting },
    onSortingChange: (updater) => {
      onSearchChange({
        sort: sortingSearch(functionalUpdate(updater, sorting)),
        page: 1,
      })
    },
    sortDescFirst: false,
    enableSortingRemoval: false,
    enableMultiSort: false,
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, pagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
    autoResetPageIndex: false,
  })
  const currentPageIndex = Math.min(
    pageIndex,
    Math.max(0, table.getPageCount() - 1),
  )
  useEffect(() => {
    if (grants.isSuccess && currentPageIndex !== pageIndex)
      onSearchChange({ page: currentPageIndex + 1 })
  }, [grants.isSuccess, currentPageIndex, pageIndex, onSearchChange])

  const content = grants.isPending ? (
    <LoadingState title="Loading access…" />
  ) : grants.isError ? (
    <ErrorState
      title="Access could not be loaded"
      description="The authorization service could not return environment grants."
      retry={() => void grants.refetch()}
    />
  ) : (
    <PageViewport>
      <DataPageShell
        title="Access"
        actions={
          canManageAccess ? (
            <Button onClick={() => setGrantOpen(true)}>Grant access</Button>
          ) : undefined
        }
        notices={
          update.error ? (
            <div className="px-page-gutter pt-4">
              <Alert variant="error">
                <AlertTitle>Access change failed</AlertTitle>
                <AlertDescription>
                  {update.error instanceof Error
                    ? update.error.message
                    : 'The access change could not be completed.'}
                </AlertDescription>
              </Alert>
            </div>
          ) : null
        }
        filters={[
          {
            id: 'access-principal-type',
            label: 'Principal type',
            type: 'select',
            value: principalFilter,
            options: [
              { value: 'all', label: 'All' },
              { value: 'user', label: 'Users' },
              { value: 'group', label: 'Groups' },
              { value: 'service_account', label: 'Service accounts' },
            ],
            onValueChange: (value) => {
              onSearchChange({
                principal: value as PrincipalKind | 'all',
                page: 1,
              })
            },
          },
        ]}
        pagination={{
          summary:
            filteredItems.length === 0
              ? 'No grants'
              : `Showing ${currentPageIndex * pageSize + 1}–${Math.min((currentPageIndex + 1) * pageSize, filteredItems.length)} of ${filteredItems.length}`,
          pageSize,
          pageSizeId: 'access-page-size',
          onPageSizeChange: (value) => {
            onSearchChange({ pageSize: value, page: 1 })
          },
          clearFiltersDisabled:
            principalFilter === 'all' && currentPageIndex === 0,
          onClearFilters: () => {
            onSearchChange({ principal: 'all', page: 1 })
          },
          canPrevious: table.getCanPreviousPage(),
          canNext: table.getCanNextPage(),
          onPrevious: () => table.previousPage(),
          onNext: () => table.nextPage(),
        }}
      >
        <DataTable table={table} scrollParent sticky />
        {filteredItems.length === 0 ? (
          <div className="page-message">
            No principal holds this kind of grant on{' '}
            {environment?.name ?? 'this environment'}.
          </div>
        ) : null}
      </DataPageShell>
    </PageViewport>
  )

  if (isApiError(grants.error) && grants.error.status === 403) return content

  return (
    <>
      {content}
      {grantOpen && canManageAccess ? (
        <GrantFormSheet
          environmentId={environmentId}
          canManageOwners={canManageOwners}
          onClose={() => setGrantOpen(false)}
        />
      ) : null}
      {editGrant && canManageAccess ? (
        <GrantFormSheet
          key={`${editGrant.principal_kind}:${editGrant.principal_id}:${editGrant.role}`}
          environmentId={environmentId}
          canManageOwners={canManageOwners}
          grant={editGrant}
          onClose={() => setEditGrant(null)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(
          deleteGrant &&
          canManageAccess &&
          (deleteGrant.role !== 'owner' || canManageOwners),
        )}
        onOpenChange={(open) => {
          if (!open && !remove.isPending) {
            remove.reset()
            setDeleteGrant(null)
          }
        }}
        title={`Revoke ${deleteGrant?.principal_name ?? 'identity'}?`}
        content={`This removes ${deleteGrant?.principal_name ?? 'this identity'}’s ${deleteGrant?.role ?? ''} role from the environment. It does not delete the identity.`}
        confirmLabel="Revoke access"
        pending={remove.isPending}
        error={remove.error?.message}
        onConfirm={async () => {
          if (!deleteGrant) return
          await remove.mutateAsync({
            environmentId: environmentId,
            principalKind: deleteGrant.principal_kind,
            principalId: deleteGrant.principal_id,
            role: deleteGrant.role,
          })
          remove.reset()
          setDeleteGrant(null)
        }}
      />
    </>
  )
}
