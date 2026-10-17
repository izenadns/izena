import { ErrorState } from '@/components/feedback/error-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { MetricCell, MetricStrip } from '@/components/data-display/metric-strip'
import {
  WorkbenchInspector,
  WorkbenchLayout,
  WorkbenchMain,
} from '@/components/layout/workbench-layout'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import {
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  Dialog as DialogRoot,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { TableActions } from '@/components/ui/table'
import { useEnvironmentAudit } from '@/features/audit/queries'
import type { DNSSEC } from '@/features/dnssec/api'
import { DNSSECKeyDetails } from '@/features/dnssec/components/dnssec-key-details'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import { DnsEmptyState } from '@/features/zones/components/dns-empty-state'
import { ZoneIndex } from '@/features/zones/components/zone-index'
import { ZoneInspector } from '@/features/zones/components/zone-inspector'
import type { DnsSearch } from '@/features/zones/search'
import { parseRecord } from '@/features/zones/record-schemas'
import { isApiError } from '@/lib/api/errors'
import { formatDateTime } from '@/lib/format/date'
import {
  sortingSearch,
  tablePagination,
  tableSorting,
} from '@/lib/routing/table-search'
import { cn } from '@/lib/utils'
import { useQueryClient } from '@tanstack/react-query'
import {
  cellSpanningFeature,
  createColumnHelper,
  createPaginatedRowModel,
  createSortedRowModel,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  rowSortingFeature,
  tableFeatures,
  useTable,
  type SortingState,
} from '@tanstack/react-table'
import { useEffect, useMemo, useState } from 'react'
import type { RRset, Zone } from '../api'
import { downloadBindZone, renderBindZone } from '../bind-export'
import { RecordTypeLabel } from '../components/record-type-label'
import { ZoneActionsMenu } from '../components/zone-actions-menu'
import {
  useDnsWorkbenchOperations,
  type DnsWorkbenchOperations,
} from '../hooks/use-dns-workbench-operations'
import {
  useEnvironmentZoneWorkspace,
  type ZoneEntry,
} from '../hooks/use-environment-zone-workspace'
import { useZoneRRsets } from '../hooks/use-zone-rrsets'
import { invalidateZones } from '../queries'
import {
  isLegacyRRType,
  isManagedRRType,
  recordCategoryLabels,
  rrCategory,
} from '../record-types'
import { compareRRsetOwners, compareRRTypes } from '../rrset-order'
import { rrsetOwnerDisplay } from '../rrset-owner-display'
import { type ProjectedRRset } from '../rrset-projection'

type ListedRRset = ProjectedRRset

const rrsetTableFeatures = tableFeatures({
  cellSpanningFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
  rowSortingFeature,
  rowPaginationFeature,
  sortedRowModel: createSortedRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
})

const rrsetColumn = createColumnHelper<typeof rrsetTableFeatures, ListedRRset>()

function normalizeRRsetSorting(sorting: SortingState): SortingState {
  const primary = sorting[0]
  if (!primary || !['name', 'type', 'ttl'].includes(primary.id)) {
    return [
      { id: 'name', desc: false },
      { id: 'type', desc: false },
    ]
  }

  if (primary.id === 'name') return [primary, { id: 'type', desc: false }]
  if (primary.id === 'type') return [primary, { id: 'name', desc: false }]
  return [primary, { id: 'name', desc: false }, { id: 'type', desc: false }]
}

type DnsWorkbenchProps = {
  search: DnsSearch
  onSearchChange: (patch: Partial<DnsSearch>) => void
  environmentId: string
  onSelectionChange: (serverId: string, zoneId: string) => void
}

export function DnsWorkbenchPage(props: DnsWorkbenchProps) {
  const operations = useDnsWorkbenchOperations(props)
  return (
    <>
      <DnsWorkbenchContent {...props} operations={operations} />
      {operations.overlays}
    </>
  )
}

function DnsWorkbenchContent({
  search: view,
  onSearchChange,
  environmentId,
  onSelectionChange,
  operations,
}: DnsWorkbenchProps & { operations: DnsWorkbenchOperations }) {
  const selectedServerId = view.server
  const selectedZoneKey =
    view.server && view.zone ? `${view.server}:${view.zone}` : undefined
  const queryClient = useQueryClient()
  const catalog = useEnvironmentCatalog()
  const environmentRole =
    catalog.data?.items.find((environment) => environment.id === environmentId)
      ?.role ?? undefined
  const workspace = useEnvironmentZoneWorkspace(environmentId)
  const zoneSearch = view.zoneQ
  const serverFilter = view.serverFilter
  const kindFilter = view.kind
  const rrSearch = view.q
  const rrTypeFilter = view.type
  const rrCategoryFilter = view.category
  const rrStateFilter = view.state
  const rrsetPagination = tablePagination(view)
  const { pageIndex: rrsetPageIndex, pageSize: rrsetPageSize } = rrsetPagination
  const rrsetSorting = normalizeRRsetSorting(tableSorting(view.sort))
  const [bindPreview, setBindPreview] = useState<Zone | null>(null)
  const [dnssecDetails, setDNSSECDetails] = useState<{
    zoneName: string
    dnssec: DNSSEC
  } | null>(null)

  const filteredEntries = useMemo(() => {
    const query = zoneSearch.trim().toLowerCase()
    return workspace.entries.filter((entry) => {
      if (query && !entry.zone.name.toLowerCase().includes(query)) return false
      if (serverFilter !== 'all' && entry.server.id !== serverFilter)
        return false
      if (kindFilter !== 'all' && entry.zone.kind !== kindFilter) return false
      return true
    })
  }, [kindFilter, serverFilter, workspace.entries, zoneSearch])
  const selected = useMemo(() => {
    const bySearch = selectedZoneKey
      ? workspace.entries.find((entry) => entry.key === selectedZoneKey)
      : undefined
    if (bySearch || selectedZoneKey) return bySearch
    if (selectedServerId)
      return workspace.entries.find(
        (entry) => entry.server.id === selectedServerId,
      )
    return filteredEntries[0] ?? workspace.entries[0]
  }, [filteredEntries, selectedServerId, selectedZoneKey, workspace.entries])
  const creationServers = workspace.availableServers.filter(
    (server) => environmentRole === 'owner' && server.role === 'owner',
  )
  const canCreateZone = creationServers.length > 0

  const {
    zoneQuery,
    dnssecQuery,
    rrsets: listedRRsets,
    projectionReady,
  } = useZoneRRsets(environmentId, selected?.server.id ?? '', selected?.zone, {
    inspectDNSSEC: true,
  })
  const selectedRole = zoneQuery.data?.role ?? selected?.zone.role
  const canOperate =
    zoneQuery.isSuccess &&
    (selectedRole === 'owner' ||
      selectedRole === 'admin' ||
      selectedRole === 'operator')
  const canManage =
    zoneQuery.isSuccess &&
    (selectedRole === 'owner' || selectedRole === 'admin')

  const { dnssecMutation, actionMutation, deleteRRsetMutation } = operations
  const auditQuery = useEnvironmentAudit(
    environmentRole ? environmentId : '',
    selected
      ? { serverId: selected.server.id, zoneId: selected.zone.id, limit: 5 }
      : { limit: 5 },
  )

  const filteredRRsets = listedRRsets.filter((rrset) => {
    const type = rrset.type.toUpperCase()
    if (rrTypeFilter !== 'all' && type !== rrTypeFilter) return false
    if (rrCategoryFilter !== 'all' && rrCategory(type) !== rrCategoryFilter)
      return false
    const state = rrsetState(rrset)
    if (rrStateFilter !== 'all' && state !== rrStateFilter) return false
    const query = rrSearch.trim().toLowerCase()
    return (
      !query ||
      rrset.name.toLowerCase().includes(query) ||
      type.toLowerCase().includes(query) ||
      rrset.records.some((record) =>
        record.content.toLowerCase().includes(query),
      )
    )
  })
  const clearRRsetFilters = () =>
    onSearchChange({
      q: '',
      type: 'all',
      category: 'all',
      state: 'all',
      page: 1,
    })

  const { edit: editRRset, confirm: confirmRRset } = operations
  const selectedServer = selected?.server
  const rrsetColumns = useMemo(
    () =>
      rrsetColumn.columns([
        rrsetColumn.accessor(
          (rrset) =>
            rrsetOwnerDisplay(rrset.name, zoneQuery.data?.name ?? '').name,
          {
            id: 'name',
            sortFn: (left, right) =>
              compareRRsetOwners(
                left.original.name,
                right.original.name,
                zoneQuery.data?.name ?? '',
              ),
            header: 'Name',
            cell: ({ row }) => {
              const rrset = row.original
              const owner = rrsetOwnerDisplay(rrset.name, zoneQuery.data!.name)
              return (
                <>
                  <div className="text-foreground truncate font-mono text-[12px]">
                    <span>{owner.name}</span>
                    {owner.zone ? (
                      <span className="text-text-faint">{owner.zone}</span>
                    ) : null}
                  </div>
                  {rrset.comments
                    .filter((comment) => comment.content.trim())
                    .map((comment, commentIndex) => (
                      <div
                        key={`${comment.content}-${commentIndex}`}
                        className="rrset-comment"
                      >
                        {comment.content}
                      </div>
                    ))}
                  {rrset.records.length > 1 ? (
                    <div className="label mt-1">
                      <span className="font-mono">{rrset.records.length}</span>{' '}
                      values
                    </div>
                  ) : null}
                </>
              )
            },
            meta: {
              head: {
                column: 'owner',
              },
              cell: { verticalAlign: 'top' },
            },
          },
        ),
        rrsetColumn.accessor('type', {
          id: 'type',
          sortFn: (left, right) =>
            compareRRTypes(left.original.type, right.original.type),
          header: 'Type',
          cell: ({ row }) => {
            const rrset = row.original

            return (
              <span
                title={
                  isLegacyRRType(rrset.type) ? 'legacy record type' : undefined
                }
              >
                <RecordTypeLabel type={rrset.type} />
              </span>
            )
          },
          meta: {
            head: {
              column: 'type',
            },
            cell: { verticalAlign: 'top' },
          },
        }),
        rrsetColumn.accessor((rrset) => rrset.ttl ?? undefined, {
          id: 'ttl',
          sortUndefined: 'last',
          sortFn: (left, right) =>
            (left.original.ttl ?? 0) - (right.original.ttl ?? 0),
          header: 'TTL',
          cell: ({ row }) => {
            const rrset = row.original

            return rrset.ttl ?? '—'
          },
          meta: {
            head: {
              column: 'ttl',
            },
            cell: { variant: 'muted-mono', verticalAlign: 'top' },
          },
        }),
        rrsetColumn.display({
          id: 'content',
          header: 'Content',
          spanColumns: ({ row }) =>
            canOperate &&
            !('syntheticDnssec' in row.original) &&
            !isManagedRRType(row.original.type)
              ? 1
              : 2,
          cell: ({ row }) => {
            const rrset = row.original

            return rrset.records.map((record, index) => (
              <div
                key={`${record.content}-${index}`}
                className={cn(
                  'font-mono text-[12px] break-all',
                  record.disabled && 'record-value-disabled',
                )}
              >
                {record.content}
              </div>
            ))
          },
          meta: {
            head: { column: 'content' },
            cell: { variant: 'muted', verticalAlign: 'top' },
          },
        }),
        rrsetColumn.display({
          id: 'actions',
          cell: ({ row }) => {
            const rrset = row.original
            const target = {
              environmentId,
              server: selectedServer!,
              zone: zoneQuery.data!,
            }
            if (
              !canOperate ||
              'syntheticDnssec' in rrset ||
              isManagedRRType(rrset.type)
            )
              return null

            return (
              <TableActions>
                <Button
                  type="button"
                  size="compact"
                  variant="outline"
                  onClick={() => editRRset(target, rrset)}
                >
                  Edit
                </Button>
                <Button
                  type="button"
                  size="compact"
                  variant="outline"
                  disabled={deleteRRsetMutation.isPending}
                  onClick={() =>
                    confirmRRset({
                      ...target,
                      kind: 'rrset-delete',
                      rrset,
                    })
                  }
                >
                  Del
                </Button>
              </TableActions>
            )
          },
          meta: {
            head: { column: 'actions', align: 'right' },
            cell: { align: 'right', verticalAlign: 'top' },
          },
        }),
      ]),
    [
      zoneQuery.data,
      canOperate,
      environmentId,
      selectedServer,
      editRRset,
      confirmRRset,
      deleteRRsetMutation.isPending,
    ],
  )
  const rrsetTable = useTable({
    features: rrsetTableFeatures,
    data: filteredRRsets,
    columns: rrsetColumns,
    getRowId: (rrset) => `${rrset.name}\u0000${rrset.type}`,
    state: {
      sorting: rrsetSorting,
      pagination: rrsetPagination,
    },
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, rrsetPagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
    autoResetPageIndex: false,
    sortDescFirst: false,
    enableSortingRemoval: false,
    enableMultiSort: false,
    onSortingChange: (updater) =>
      onSearchChange({
        sort: sortingSearch(
          normalizeRRsetSorting(functionalUpdate(updater, rrsetSorting)),
        ),
        page: 1,
      }),
  })
  const currentRRsetPageIndex = Math.min(
    rrsetPageIndex,
    Math.max(0, rrsetTable.getPageCount() - 1),
  )
  useEffect(() => {
    if (
      zoneQuery.isSuccess &&
      projectionReady &&
      currentRRsetPageIndex !== rrsetPageIndex
    )
      onSearchChange({ page: currentRRsetPageIndex + 1 })
  }, [
    zoneQuery.isSuccess,
    projectionReady,
    currentRRsetPageIndex,
    rrsetPageIndex,
    onSearchChange,
  ])
  const openNewZone = () =>
    operations.openNewZone(environmentId, creationServers)

  const retryWorkspaceReads = () => {
    void catalog.refetch()
    void workspace.serversQuery.refetch()
    for (const query of workspace.zoneQueries) void query.refetch()
  }

  const selectZone = (entry: ZoneEntry) => {
    onSelectionChange(entry.server.id, entry.zone.id)
  }
  const zoneIndex = (
    <ZoneIndex
      entries={filteredEntries}
      total={workspace.entries.length}
      servers={workspace.servers}
      zoneSearch={zoneSearch}
      setZoneSearch={(value) => onSearchChange({ zoneQ: value })}
      serverFilter={serverFilter}
      setServerFilter={(value) => onSearchChange({ serverFilter: value })}
      kindFilter={kindFilter}
      setKindFilter={(value) =>
        onSearchChange({ kind: value as DnsSearch['kind'] })
      }
      onClearFilters={() =>
        onSearchChange({ zoneQ: '', serverFilter: 'all', kind: 'all' })
      }
      selectedKey={selected?.key ?? ''}
      onSelect={selectZone}
      onNewZone={openNewZone}
      canCreateZone={canCreateZone}
    />
  )

  if (workspace.serversQuery.isPending)
    return <LoadingState title="Loading DNS…" />
  if (workspace.serversQuery.isError) {
    const error = workspace.serversQuery.error
    return (
      <ErrorState
        title="DNS could not be loaded"
        description={
          isApiError(error)
            ? error.message
            : 'The configured servers could not be read.'
        }
        retry={retryWorkspaceReads}
      />
    )
  }
  if (!selected && selectedZoneKey && !workspace.zonesPending) {
    return (
      <section className="page-surface">
        <WorkbenchLayout>
          {zoneIndex}
          <WorkbenchMain layout="span-inspector">
            <ErrorState
              title="Zone is not available"
              description="The requested zone could not be found on this connection."
              retry={retryWorkspaceReads}
            />
          </WorkbenchMain>
        </WorkbenchLayout>
      </section>
    )
  }
  if (!workspace.hasServers)
    return (
      <DnsEmptyState
        variant="unconfigured"
        canCreateZone={canCreateZone}
        canConfigureServer={
          environmentRole === 'owner' || environmentRole === 'admin'
        }
        environmentId={environmentId}
        onNewZone={openNewZone}
      />
    )
  if (!selected && workspace.zonesPending)
    return <LoadingState title="Reading zones…" />
  if (!selected && selectedServerId && workspace.entries.length > 0) {
    const readable = workspace.availableServers.some(
      (server) => server.id === selectedServerId,
    )
    return (
      <section className="page-surface">
        <WorkbenchLayout>
          {zoneIndex}
          <WorkbenchMain layout="span-inspector">
            {readable ? (
              <OperationalEmptyState
                title="No zones on this server"
                description="Select another zone from the index."
                actions={
                  <Button onClick={retryWorkspaceReads}>
                    Refresh zone list
                  </Button>
                }
              />
            ) : (
              <ErrorState
                title="Server zones are not available"
                description="The selected connection could not provide its zone inventory. Select another zone from the index."
                retry={retryWorkspaceReads}
              />
            )}
          </WorkbenchMain>
        </WorkbenchLayout>
      </section>
    )
  }
  if (!selected && !workspace.zonesPending) {
    const readableServers = workspace.availableServers.length
    const unavailable =
      readableServers === 0 &&
      (workspace.unreachableServers.length > 0 ||
        workspace.zoneQueries.some((query) => query.error))
    return (
      <>
        <DnsEmptyState
          variant={unavailable ? 'unavailable' : 'empty'}
          partial={workspace.zonesPartial}
          canCreateZone={canCreateZone}
          environmentId={environmentId}
          onNewZone={openNewZone}
          onRetry={retryWorkspaceReads}
        />
      </>
    )
  }

  if (!selected) return null
  // Inventory entries may omit RRsets. Never interpret those summaries as a
  // complete zone, even when a previous detail read remains in the cache.
  if (zoneQuery.isPending || (zoneQuery.isError && !zoneQuery.data)) {
    return (
      <section className="page-surface">
        <WorkbenchLayout>
          {zoneIndex}
          <WorkbenchMain layout="span-inspector">
            {zoneQuery.isPending ? (
              <LoadingState title="Reading zone details…" />
            ) : (
              <ErrorState
                title="Zone details could not be read"
                description={
                  isApiError(zoneQuery.error)
                    ? zoneQuery.error.message
                    : 'The selected PowerDNS zone could not be read.'
                }
                retry={() => void zoneQuery.refetch()}
              />
            )}
          </WorkbenchMain>
        </WorkbenchLayout>
      </section>
    )
  }
  const zone = zoneQuery.data
  const server = selected.server
  if (!zone || !server) return null
  const presentTypes = [
    ...new Set(listedRRsets.map((rrset) => rrset.type.toUpperCase())),
  ].sort()
  const presentCategories = [
    ...new Set(listedRRsets.map((rrset) => rrCategory(rrset.type))),
  ].sort()
  const soa = zone.rrsets.find((rrset) => rrset.type.toUpperCase() === 'SOA')
  const soaValues = parseRecord('SOA', soa?.records[0]?.content ?? '')
  const target = { environmentId, server, zone }

  return (
    <section className="page-surface workbench-viewport">
      <WorkbenchLayout>
        {zoneIndex}
        <WorkbenchMain surface="canvas">
          <DataPageShell
            scrollMode="workbench"
            title={zone.name}
            actions={
              <>
                <ZoneActionsMenu
                  key={`${server.id}:${zone.id}`}
                  actions={
                    zone.kind === 'primary' && canOperate ? ['notify'] : []
                  }
                  refreshing={
                    zoneQuery.isFetching ||
                    dnssecQuery.isFetching ||
                    auditQuery.isFetching
                  }
                  canExport={zoneQuery.isSuccess}
                  actionPending={actionMutation.isPending}
                  onRefresh={() => {
                    void invalidateZones(
                      queryClient,
                      environmentId,
                      server.id,
                      zone.id,
                    )
                  }}
                  onExport={() => setBindPreview(zone)}
                  onZoneAction={() =>
                    operations.confirm({ ...target, kind: 'notify' })
                  }
                />
                {canOperate ? (
                  <Button onClick={() => operations.edit(target, 'new')}>
                    + RRset
                  </Button>
                ) : null}
              </>
            }
            summary={
              <MetricStrip>
                <MetricCell
                  label="Serial"
                  value={zone.serial ?? '—'}
                  compact
                  technical
                />
                <MetricCell
                  label="RRsets"
                  value={
                    projectionReady
                      ? listedRRsets.length
                      : dnssecQuery.isPending
                        ? '…'
                        : '—'
                  }
                  compact
                  technical
                />
                <MetricCell label="Kind" value={zone.kind} compact />
                <MetricCell
                  label="Server check"
                  value={
                    server.last_tested_at
                      ? formatDateTime(server.last_tested_at)
                      : 'Not tested'
                  }
                  compact
                />
              </MetricStrip>
            }
            notices={
              <>
                {workspace.zonesPartial ? (
                  <div className="m-5">
                    <Alert variant="warn">
                      <AlertTitle>
                        Some server zones could not be read
                      </AlertTitle>
                      <AlertDescription>
                        The workbench is showing zones returned by reachable
                        PowerDNS connections. Other connections could not be
                        read, so this list may be incomplete.
                        <div className="mt-3">
                          <Button
                            size="compact"
                            variant="outline"
                            onClick={retryWorkspaceReads}
                          >
                            Refresh zone list
                          </Button>
                        </div>
                      </AlertDescription>
                    </Alert>
                  </div>
                ) : null}
                {zoneQuery.isError ? (
                  <div className="m-5">
                    <Alert variant="warn">
                      <AlertTitle>
                        Zone refresh failed — showing last-read records
                      </AlertTitle>
                      <AlertDescription>
                        Close any confirmation and refresh the zone before
                        taking another action. These records may no longer match
                        PowerDNS.
                      </AlertDescription>
                    </Alert>
                  </div>
                ) : null}
              </>
            }
            filters={[
              {
                id: 'dns-rr-search',
                label: 'Search',
                type: 'text',
                value: rrSearch,
                placeholder: 'name, type, content…',
                onValueChange: (value) => {
                  onSearchChange({ q: value, page: 1 })
                },
              },
              {
                id: 'dns-rr-type',
                label: 'Type',
                type: 'select',
                value: rrTypeFilter,
                options: [
                  { value: 'all', label: 'Any type' },
                  ...presentTypes.map((type) => ({ value: type, label: type })),
                ],
                onValueChange: (value) => {
                  onSearchChange({ type: value, page: 1 })
                },
              },
              {
                id: 'dns-rr-category',
                label: 'Category',
                type: 'select',
                value: rrCategoryFilter,
                options: [
                  { value: 'all', label: 'Any category' },
                  ...presentCategories.map((category) => ({
                    value: category,
                    label: recordCategoryLabels[category],
                  })),
                ],
                onValueChange: (value) => {
                  onSearchChange({ category: value, page: 1 })
                },
              },
              {
                id: 'dns-rr-state',
                label: 'State',
                type: 'select',
                value: rrStateFilter,
                options: [
                  { value: 'all', label: 'Any state' },
                  { value: 'enabled', label: 'Enabled' },
                  { value: 'disabled', label: 'Disabled' },
                  { value: 'mixed', label: 'Mixed' },
                ],
                onValueChange: (value) => {
                  onSearchChange({
                    state: value as DnsSearch['state'],
                    page: 1,
                  })
                },
              },
            ]}
            pagination={{
              summary: !projectionReady
                ? dnssecQuery.isPending
                  ? 'Reading DNSSEC entries…'
                  : 'DNSSEC entries unavailable'
                : filteredRRsets.length === 0
                  ? 'No RRsets'
                  : `Showing ${currentRRsetPageIndex * rrsetPageSize + 1}–${Math.min((currentRRsetPageIndex + 1) * rrsetPageSize, filteredRRsets.length)} of ${filteredRRsets.length} entries`,
              pageSize: rrsetPageSize,
              pageSizeId: 'dns-rrset-page-size',
              onPageSizeChange: (value) => {
                onSearchChange({ pageSize: value, page: 1 })
              },
              clearFiltersDisabled:
                !rrSearch &&
                rrTypeFilter === 'all' &&
                rrCategoryFilter === 'all' &&
                rrStateFilter === 'all' &&
                currentRRsetPageIndex === 0,
              onClearFilters: clearRRsetFilters,
              canPrevious: rrsetTable.getCanPreviousPage(),
              canNext: rrsetTable.getCanNextPage(),
              pending: zoneQuery.isFetching || dnssecQuery.isFetching,
              onPrevious: () => rrsetTable.previousPage(),
              onNext: () => rrsetTable.nextPage(),
            }}
          >
            <DataTable
              table={rrsetTable}
              scrollParent="desktop"
              sticky="desktop"
            />
            {!filteredRRsets.length ? (
              <div className="text-text-muted px-5 py-8 text-[13px]">
                {listedRRsets.length
                  ? 'No RRsets match the current filters.'
                  : 'PowerDNS reports no RRsets in this zone.'}
              </div>
            ) : null}
          </DataPageShell>
        </WorkbenchMain>
        <WorkbenchInspector>
          <ZoneInspector
            environmentId={environmentId}
            entry={{ ...selected, zone }}
            canManage={canManage}
            canDelete={
              environmentRole === 'owner' &&
              selectedRole === 'owner' &&
              zoneQuery.isSuccess
            }
            showAudit={Boolean(environmentRole)}
            dnssecQuery={dnssecQuery}
            dnssecMutation={dnssecMutation}
            onToggleDNSSEC={(enabled) =>
              operations.confirm({ ...target, kind: 'dnssec', enabled })
            }
            onViewDNSSEC={() => {
              if (dnssecQuery.data)
                setDNSSECDetails({
                  zoneName: zone.name,
                  dnssec: dnssecQuery.data,
                })
            }}
            soa={soa}
            soaValues={soaValues}
            onEditSOA={() => operations.edit(target, soa ?? 'soa-new')}
            auditItems={auditQuery.data?.items ?? []}
            auditLoading={auditQuery.isPending}
            auditError={auditQuery.isError}
            onRetryActivity={() => void auditQuery.refetch()}
            onDeleteZone={() =>
              operations.confirm({ ...target, kind: 'zone-delete' })
            }
          />
        </WorkbenchInspector>
      </WorkbenchLayout>
      <DialogRoot
        open={Boolean(bindPreview)}
        onOpenChange={(open) => {
          if (!open) setBindPreview(null)
        }}
      >
        <DialogContent size="medium">
          <DialogHeader>
            <DialogTitle>Export zone — BIND format</DialogTitle>
          </DialogHeader>
          <DialogBody spacing="flush">
            <pre className="mono text-text-muted max-h-[min(60vh,420px)] overflow-auto px-5 py-4 text-[11px] leading-relaxed whitespace-pre">
              {bindPreview ? renderBindZone(bindPreview) : ''}
            </pre>
          </DialogBody>
          <DialogFooter>
            <Button
              type="button"
              variant="secondary"
              onClick={() => setBindPreview(null)}
            >
              Close
            </Button>
            <Button
              type="button"
              onClick={() => {
                if (bindPreview) downloadBindZone(bindPreview)
                setBindPreview(null)
              }}
            >
              Download .zone
            </Button>
          </DialogFooter>
        </DialogContent>
      </DialogRoot>
      <Sheet
        open={Boolean(dnssecDetails)}
        onOpenChange={(open) => {
          if (!open) setDNSSECDetails(null)
        }}
      >
        <SheetContent>
          <SheetHeader>
            <SheetTitle>DNSSEC details — {dnssecDetails?.zoneName}</SheetTitle>
          </SheetHeader>
          <SheetBody>
            <div className="px-5 py-4">
              {dnssecDetails ? (
                <DNSSECKeyDetails dnssec={dnssecDetails.dnssec} />
              ) : null}
            </div>
          </SheetBody>
          <SheetFooter>
            <Button
              type="button"
              variant="secondary"
              onClick={() => setDNSSECDetails(null)}
            >
              Close
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </section>
  )
}

function rrsetState(
  rrset: Pick<RRset, 'records'>,
): 'enabled' | 'disabled' | 'mixed' {
  const disabled = rrset.records.filter((record) => record.disabled).length
  return disabled === 0
    ? 'enabled'
    : disabled === rrset.records.length
      ? 'disabled'
      : 'mixed'
}
