import { useBoundedPageIndex } from '@/hooks/use-bounded-page-index'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import type { AccessSearch } from '@/features/access/search'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import {
  sortingSearch,
  paginationSearch,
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
import { useMemo, useState } from 'react'

import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState, RefreshError } from '@/components/feedback/error-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import { distinguishById } from '@/components/forms/disambiguate-option-labels'
import { PrincipalName } from '@/components/data-display/principal-name'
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
import { isReadDenied } from '@/lib/api/errors'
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
import { targetKey } from '@/lib/resources'
import { grantCatalog } from '../product-grants'
import { GrantRoleGuide } from '../components/grant-role-guide'
import { grantRoleOptions, kindLabels } from '../grant-draft'
import { accessError } from '../mutation-error'

const { selection: targetSelection } = grantCatalog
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
  EnvironmentGrant & { ambiguous: boolean }
>()

type Role = EnvironmentGrantCreateRequest['role']

function grantKey(grant: EnvironmentGrant) {
  const targets =
    grant.scope === 'selected_items' ? grant.targets.map(targetKey).sort() : []
  return JSON.stringify([
    grant.principal_kind,
    grant.principal_id,
    grant.role,
    grant.scope,
    targets,
  ])
}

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
  const [dialog, setDialog] = useState<
    'create' | { mode: 'revoke' | 'edit'; grant: EnvironmentGrant } | null
  >(null)
  const grants = useEnvironmentGrants(environmentId)
  const update = useUpdateEnvironmentGrant()
  const remove = useDeleteEnvironmentGrant()
  const { mutateAsync: updateGrant } = update
  const { reset: resetRemove } = remove

  const items = useMemo(() => {
    const rows = grants.data ?? []
    const nameFor = (row: EnvironmentGrant) =>
      row.principal_name ?? kindLabels[row.principal_kind]
    const label = distinguishById(rows.map(nameFor))
    return rows.map((row) => {
      const name = nameFor(row)
      const display = label(name, row.principal_id)
      return { ...row, principal_name: display, ambiguous: name !== display }
    })
  }, [grants.data])
  const selection = dialog && dialog !== 'create' ? dialog : undefined
  const target =
    selection &&
    items.find((grant) => grantKey(grant) === grantKey(selection.grant))
  const targetMissing = grants.isSuccess && !target
  const deleteGrant =
    selection?.mode === 'revoke' ? (target ?? selection.grant) : undefined
  const editGrant =
    selection?.mode === 'edit' ? (target ?? selection.grant) : undefined
  const readOnly = !grants.isSuccess || grants.isFetching
  const refreshError = grants.isError ? (
    <RefreshError
      pending={grants.isFetching}
      retry={() => void grants.refetch()}
    />
  ) : null
  const filteredItems =
    principalFilter === 'all'
      ? items
      : items.filter((grant) => grant.principal_kind === principalFilter)
  const grantColumns = useMemo(
    () =>
      grantColumn.columns([
        grantColumn.accessor((grant) => grant.principal_name, {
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
                {grant.principal_name}
              </PrincipalName>
            )
          },
        }),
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
                disabled={readOnly || update.isPending}
                onValueChange={(next) => {
                  if (readOnly || update.isPending) return
                  const nextRole = next as Role
                  const nextScope =
                    nextRole === 'owner' ? 'environment' : grant.scope
                  void updateGrant({
                    environmentId,
                    principalKind: grant.principal_kind,
                    principalId: grant.principal_id,
                    role: grant.role,
                    data: {
                      role: nextRole,
                      scope: nextScope,
                      ...(nextScope === 'selected_items'
                        ? { targets: grant.targets }
                        : {}),
                    },
                  }).catch(() => undefined)
                }}
              >
                <SelectTrigger
                  width="medium"
                  aria-label={`Role for ${grant.principal_name}`}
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
            const selection =
              targetSelection &&
              grant.targets.every(
                ({ parent }) => parent.kind === targetSelection.kind,
              )
                ? targetSelection
                : undefined
            const item = selection?.item ?? 'item'

            return (
              <div className="flex flex-wrap items-center gap-2">
                <span className="secondary-note-compact">
                  {grant.scope === 'environment'
                    ? `All ${item}s`
                    : `${grant.targets.length} selected ${item}${grant.targets.length === 1 ? '' : 's'}`}
                </span>
                {selection && canManageAccess && grant.role !== 'owner' ? (
                  <Button
                    size="compact"
                    variant="outline"
                    disabled={update.isPending}
                    onClick={() => {
                      setDialog({ mode: 'edit', grant })
                    }}
                  >
                    {grant.scope === 'selected_items'
                      ? `Edit ${selection.item}s`
                      : `Limit ${selection.item}s`}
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
                        aria-label={
                          grant.ambiguous
                            ? `Revoke · ${grant.principal_name}`
                            : undefined
                        }
                        disabled={remove.isPending}
                        onClick={() => {
                          resetRemove()
                          setDialog({ mode: 'revoke', grant })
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
      readOnly,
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
    getRowId: grantKey,
    state: { pagination, sorting },
    onSortingChange: (updater) => {
      onSearchChange(sortingSearch(functionalUpdate(updater, sorting)))
    },
    sortDescFirst: false,
    enableSortingRemoval: false,
    enableMultiSort: false,
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, pagination)
      onSearchChange(paginationSearch(next))
    },
    autoResetPageIndex: false,
  })
  const currentPageIndex = useBoundedPageIndex(
    pageIndex,
    table.getPageCount(),
    grants.isSuccess,
    onSearchChange,
  )

  const revokeError = accessError(remove.error, 'Request failed')
  const roleNotice = update.isError ? (
    <div className="px-page-gutter pt-4">
      <MutationErrorAlert
        failed={update.isError}
        {...accessError(update.error, 'Access change failed')}
      />
    </div>
  ) : null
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
            <Button onClick={() => setDialog('create')}>Grant access</Button>
          ) : undefined
        }
        notices={roleNotice}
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

  if (
    dialog &&
    (isReadDenied(grants.error) ||
      !canManageAccess ||
      (selection?.grant.role === 'owner' && !canManageOwners) ||
      (deleteGrant && targetMissing && remove.isIdle))
  ) {
    setDialog(null)
  }
  if (isReadDenied(grants.error)) return content

  return (
    <>
      {grants.isError ? roleNotice : null}
      {content}
      {dialog === 'create' && canManageAccess ? (
        <GrantFormSheet
          environmentId={environmentId}
          canManageOwners={canManageOwners}
          readOnly={readOnly}
          refreshError={refreshError}
          onClose={() => setDialog(null)}
        />
      ) : null}
      {editGrant && canManageAccess ? (
        <GrantFormSheet
          key={grantKey(editGrant)}
          environmentId={environmentId}
          canManageOwners={canManageOwners}
          readOnly={readOnly || !target}
          refreshError={refreshError}
          targetMissing={targetMissing}
          grant={editGrant}
          onClose={() => setDialog(null)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(deleteGrant)}
        confirmDisabled={readOnly || !target}
        onOpenChange={(open) => {
          if (!open && !remove.isPending) {
            remove.reset()
            setDialog(null)
          }
        }}
        title={`Revoke ${deleteGrant?.principal_name ?? 'identity'}?`}
        content={`This removes ${deleteGrant?.principal_name ?? 'this identity'}’s ${deleteGrant?.role ?? ''} role from the environment. It does not delete the identity.`}
        confirmLabel="Revoke access"
        pending={remove.isPending}
        errorTitle={revokeError.title}
        error={
          remove.isError ? (
            <>
              {revokeError.error?.message ?? revokeError.fallback}
              {refreshError}
            </>
          ) : (
            refreshError
          )
        }
        onConfirm={async () => {
          if (!deleteGrant || !target) return
          await remove.mutateAsync({
            environmentId: environmentId,
            principalKind: deleteGrant.principal_kind,
            principalId: deleteGrant.principal_id,
            role: deleteGrant.role,
          })
          remove.reset()
          setDialog((current) => (current === selection ? null : current))
        }}
      />
    </>
  )
}
