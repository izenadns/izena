import { useBoundedPageIndex } from '@/hooks/use-bounded-page-index'
import { parentKey } from '@/lib/resources'
import { serverParent } from '@/features/servers/server-parent'
import { ErrorState } from '@/components/feedback/error-state'
import { useReadDenied } from '@/hooks/use-read-denied'
import { LoadingState } from '@/components/feedback/loading-state'
import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { MetricCell, MetricStrip } from '@/components/data-display/metric-strip'
import {
  WorkbenchInspector,
  WorkbenchLayout,
  WorkbenchMain,
  WorkbenchViewport,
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
import { DNSSECKeyDetails } from '@/features/dnssec/components/dnssec-key-details'
import { zonePermissions } from '../zone-actions'
import { isServerReadEligible } from '@/features/servers/status'
import type { Server } from '@/features/servers/api'
import { serverChange } from '@/features/servers/queries'
import { DnsEmptyState } from '@/features/zones/components/dns-empty-state'
import { availableZoneKinds } from '../zone-kinds'
import { ZoneIndex } from '@/features/zones/components/zone-index'
import { ZoneCopies } from '../components/zone-copies'
import { ZoneInspector } from '@/features/zones/components/zone-inspector'
import type { DnsSearch } from '@/features/zones/search'
import {
  creatableRecordTypes,
  parseRecord,
  supportsRecordCreation,
} from '@/features/zones/record-schemas'
import { isApiError } from '@/lib/api/errors'
import { formatDateTime } from '@/lib/format/date'
import {
  sortingSearch,
  paginationSearch,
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
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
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
import { invalidateZones, useZone, zoneQueryOptions } from '../queries'
import {
  isLegacyRRType,
  isManagedRRType,
  recordCategoryLabels,
  rrCategory,
} from '../record-types'
import { compareRRsetOwners, compareRRTypes } from '../rrset-order'
import { rrsetOwnerDisplay } from '../rrset-owner-display'
import { projectZoneRRsets, type ProjectedRRset } from '../rrset-projection'

const rrsetTableFeatures = tableFeatures({
  cellSpanningFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
  rowSortingFeature,
  rowPaginationFeature,
  sortedRowModel: createSortedRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
})

const rrsetColumn = createColumnHelper<
  typeof rrsetTableFeatures,
  ProjectedRRset
>()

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
  onSearchChange: (patch: Partial<DnsSearch>) => Promise<void>
  environmentId: string
  onSelectionChange: (serverId: string, zoneId: string) => void
}

export function DnsWorkbenchPage(props: DnsWorkbenchProps) {
  const workspace = useEnvironmentZoneWorkspace(
    props.environmentId,
    props.search,
  )
  const servers = workspace.serversById
  const change = (server: Server) =>
    workspace.denied
      ? 'scope'
      : workspace.serversQuery.data
        ? serverChange(server, servers.get(server.id))
        : undefined
  const previous = useRef(servers)
  useLayoutEffect(() => {
    const id = props.search.server
    const prior = id && previous.current.get(id)
    if (prior && change(prior) === 'scope' && !servers.has(prior.id))
      void props.onSearchChange({ server: '', zone: '', page: 1 })
    previous.current = servers
  })
  const operations = useDnsWorkbenchOperations(
    { ...props, servers, ownsEnvironment: workspace.ownsEnvironment },
    change,
  )
  if (workspace.denied)
    return (
      <>
        <ErrorState
          title="Zone access changed"
          description="Check your access again to reload zones and records."
          retry={() => void workspace.directory.refetch()}
        />
        {operations.overlays}
      </>
    )
  return (
    <>
      <DnsWorkbenchContent
        key={JSON.stringify(
          workspace.servers
            .map((s) => `${s.id}/${s.scope_revision ?? ''}`)
            .sort(),
        )}
        workspace={workspace}
        {...props}
        operations={operations}
        change={change}
      />
      {operations.overlays}
    </>
  )
}

function DnsWorkbenchContent({
  workspace,
  search: view,
  onSearchChange,
  environmentId,
  onSelectionChange,
  operations,
  change,
}: DnsWorkbenchProps & {
  workspace: ReturnType<typeof useEnvironmentZoneWorkspace>
  operations: DnsWorkbenchOperations
  change: (server: Server) => ReturnType<typeof serverChange>
}) {
  const selectedServerId = view.server
  const selectedZoneKey =
    view.server && view.zone ? `${view.server}:${view.zone}` : undefined
  const queryClient = useQueryClient()
  const { catalog, environmentRole, ownsEnvironment } = workspace
  const zoneSearch = view.zoneQ
  const serverFilter = view.serverFilter
  const kindFilter = view.kind
  const rrSearch = view.q
  const rrTypeFilter = view.type
  const rrCategoryFilter = view.category
  const rrsetPagination = tablePagination(view)
  const { pageIndex: rrsetPageIndex, pageSize: rrsetPageSize } = rrsetPagination
  const rrsetSorting = normalizeRRsetSorting(tableSorting(view.sort))
  const listedSelection = workspace.selection?.entry
  const group = workspace.selection?.group
  const creationServers = workspace.availableServers.filter(
    (server) => ownsEnvironment && server.role === 'owner',
  )
  const canCreateZone = creationServers.length > 0

  const detailServer =
    listedSelection?.server ??
    (selectedZoneKey
      ? workspace.servers.find(
          (server) =>
            server.id === selectedServerId &&
            isServerReadEligible(server.last_test_status),
        )
      : undefined)
  const detailZoneId = listedSelection?.zone.id ?? view.zone ?? ''
  const zoneQuery = useZone(
    environmentId,
    detailServer?.id ?? '',
    detailZoneId,
    detailServer,
  )
  const listedRRsets = useMemo(
    () => (zoneQuery.data ? projectZoneRRsets(zoneQuery.data) : []),
    [zoneQuery.data],
  )
  const projectionReady =
    zoneQuery.isSuccess && !zoneQuery.data.record_inventory_incomplete
  // An exact read can contradict a group even on first open. Hold its
  // links back while the directory resolves the relationship again.
  const contradicted =
    listedSelection &&
    zoneQuery.data &&
    (listedSelection.zone.kind !== zoneQuery.data.kind ||
      listedSelection.zone.name.toLowerCase() !==
        zoneQuery.data.name.toLowerCase())
  // A secondary can change supplier without changing its public zone fields.
  // Only the scoped directory can confirm those links after an exact read.
  const linkedRead =
    listedSelection?.transfer_role === 'secondary' &&
    (listedSelection.suppliers?.length || (group?.copies.length ?? 0) > 1) &&
    zoneQuery.isSuccess
      ? `${listedSelection.key}:${zoneQuery.dataUpdatedAt}`
      : undefined
  const [checkedRead, setCheckedRead] = useState<string>()
  const hideLinks =
    contradicted ||
    (linkedRead && (checkedRead !== linkedRead || workspace.directory.isError))
  const { refetch: refetchDirectory } = workspace.directory
  useEffect(() => {
    if (!contradicted && !linkedRead) return
    let active = true
    void refetchDirectory().then(() => {
      if (active) setCheckedRead(linkedRead)
    })
    return () => {
      active = false
    }
  }, [contradicted, linkedRead, refetchDirectory])
  const zoneReadError = isApiError(zoneQuery.error)
    ? zoneQuery.error
    : undefined
  const zoneUnavailable = useReadDenied(zoneQuery)
  const [preview, setPreview] = useState<{
    server: Server
    zone: Zone
    kind: 'bind' | 'dnssec'
  } | null>(null)
  if (
    preview &&
    (zoneUnavailable ||
      change(preview.server) ||
      preview.zone !== zoneQuery.data)
  )
    setPreview(null)
  const bindPreview = preview?.kind === 'bind' ? preview.zone : undefined
  const dnssecDetails =
    preview?.kind === 'dnssec' ? preview.zone.dnssec_details : undefined
  useLayoutEffect(() => {
    if (!selectedZoneKey && listedSelection && !zoneUnavailable)
      void onSearchChange({
        server: listedSelection.server.id,
        zone: listedSelection.zone.id,
      })
    if (selectedZoneKey && zoneReadError?.kind === 'forbidden')
      void onSearchChange({ server: '', zone: '', page: 1 })
  }, [
    listedSelection,
    selectedZoneKey,
    zoneReadError,
    zoneUnavailable,
    onSearchChange,
  ])
  const selected =
    listedSelection ??
    (detailServer && selectedZoneKey && zoneQuery.data && !zoneUnavailable
      ? { key: selectedZoneKey, server: detailServer, zone: zoneQuery.data }
      : undefined)
  const { canOperate, canManage, canDelete } = zonePermissions(
    zoneQuery.isSuccess && zoneQuery.data.zone_context
      ? zoneQuery.data
      : undefined,
    ownsEnvironment,
  )
  const individual = zoneQuery.data?.capabilities?.record_model === 'records'
  const recordLabel = individual ? 'records' : 'RRsets'
  const canWriteRecords =
    canOperate &&
    (individual
      ? zoneQuery.data?.capabilities?.write_records === true
      : zoneQuery.data?.capabilities?.write_rrsets === true)
  const managedRecordTypes = zoneQuery.data?.capabilities?.managed_record_types

  const {
    dnssecMutation,
    actionMutation,
    deleteRRsetMutation,
    deleteRecordMutation,
  } = operations
  const deletingRecord = individual
    ? deleteRecordMutation.isPending
    : deleteRRsetMutation.isPending
  const auditQuery = useEnvironmentAudit(
    selected ? environmentId : '',
    selected
      ? {
          parent: parentKey(serverParent(selected.server.id)),
          itemId: selected.zone.id,
          limit: 4,
        }
      : {},
  )

  const hasServingState = listedRRsets.some((rrset) =>
    rrset.records.some((record) => record.disabled !== undefined),
  )
  const rrStateFilter = hasServingState ? view.state : 'all'
  const query = rrSearch.trim().toLowerCase()
  const filteredRRsets = listedRRsets.filter((rrset) => {
    const type = rrset.type.toUpperCase()
    if (rrTypeFilter !== 'all' && type !== rrTypeFilter) return false
    if (rrCategoryFilter !== 'all' && rrCategory(type) !== rrCategoryFilter)
      return false
    if (rrStateFilter !== 'all' && rrsetState(rrset) !== rrStateFilter)
      return false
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
    void onSearchChange({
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
                column: 'name',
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
              column: 'short',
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

            return rrset.automatic_ttl ? 'Auto' : (rrset.ttl ?? '—')
          },
          meta: {
            head: {
              column: 'numeric',
            },
            cell: { variant: 'muted-mono', verticalAlign: 'top' },
          },
        }),
        rrsetColumn.display({
          id: 'content',
          header: 'Content',
          spanColumns: ({ row }) =>
            canWriteRecords &&
            !('published' in row.original) &&
            supportsRecordCreation(row.original.type) &&
            !isManagedRRType(row.original.type, managedRecordTypes)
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
            head: { column: 'value' },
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
              !canWriteRecords ||
              'published' in rrset ||
              !supportsRecordCreation(rrset.type) ||
              isManagedRRType(rrset.type, managedRecordTypes)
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
                  disabled={deletingRecord}
                  onClick={() =>
                    confirmRRset(
                      rrset.recordId
                        ? {
                            ...target,
                            kind: 'record-delete',
                            record: rrset,
                            recordId: rrset.recordId,
                          }
                        : { ...target, kind: 'rrset-delete', rrset },
                    )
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
      canWriteRecords,
      managedRecordTypes,
      environmentId,
      selectedServer,
      editRRset,
      confirmRRset,
      deletingRecord,
    ],
  )
  const rrsetTable = useTable({
    features: rrsetTableFeatures,
    data: filteredRRsets,
    columns: rrsetColumns,
    getRowId: (rrset, index) =>
      'recordId' in rrset && rrset.recordId
        ? `record:${rrset.recordId}`
        : 'published' in rrset
          ? `published:${rrset.name.toLowerCase()}\u0000${rrset.type.toUpperCase()}\u0000${index}\u0000${rrset.records.map((r) => r.content).join('\u0000')}`
          : `rrset:${rrset.name.toLowerCase()}\u0000${rrset.type.toUpperCase()}`,
    state: {
      sorting: rrsetSorting,
      pagination: rrsetPagination,
    },
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, rrsetPagination)
      void onSearchChange(paginationSearch(next))
    },
    autoResetPageIndex: false,
    sortDescFirst: false,
    enableSortingRemoval: false,
    enableMultiSort: false,
    onSortingChange: (updater) =>
      void onSearchChange(
        sortingSearch(
          normalizeRRsetSorting(functionalUpdate(updater, rrsetSorting)),
        ),
      ),
  })
  const currentRRsetPageIndex = useBoundedPageIndex(
    rrsetPageIndex,
    rrsetTable.getPageCount(),
    projectionReady,
    onSearchChange,
  )

  const openNewZone = () =>
    operations.openNewZone(environmentId, creationServers)

  const retryWorkspaceReads = () => {
    void catalog.refetch()
    void workspace.serversQuery.refetch()
    workspace.refresh()
  }

  const selectZone = (entry: ZoneEntry) => {
    onSelectionChange(entry.server.id, entry.zone.id)
  }
  const pagination = workspace.pagination
  const progress = workspace.zonesRefreshing ? (
    <span role="status">Refreshing zone list…</span>
  ) : null
  const copies = !hideLinks && group?.copies
  const zoneIndex = (
    <ZoneIndex
      groups={
        hideLinks && group
          ? workspace.groups.filter((row) => row !== group)
          : workspace.groups
      }
      selectedGroup={group}
      incomplete={
        Boolean(hideLinks) || workspace.zonesPartial || pagination.hasMore
      }
      onRetry={workspace.refreshFailed ? workspace.refresh : undefined}
      pagination={pagination}
      kinds={availableZoneKinds(workspace.kinds, kindFilter)}
      servers={workspace.servers}
      zoneSearch={zoneSearch}
      setZoneSearch={(value) => onSearchChange({ zoneQ: value })}
      serverFilter={serverFilter}
      setServerFilter={(value) => onSearchChange({ serverFilter: value })}
      kindFilter={kindFilter}
      setKindFilter={(value) =>
        void onSearchChange({ kind: value as DnsSearch['kind'] })
      }
      onClearFilters={() =>
        void onSearchChange({ zoneQ: '', serverFilter: 'all', kind: 'all' })
      }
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
  if (selectedZoneKey && !detailServer) {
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
        canConfigureServer={ownsEnvironment || environmentRole === 'admin'}
        environmentId={environmentId}
        onNewZone={openNewZone}
      />
    )
  if (
    detailServer &&
    detailZoneId &&
    (zoneQuery.isPending ||
      (zoneQuery.isError && (!zoneQuery.data || zoneUnavailable)))
  ) {
    return (
      <section className="page-surface">
        <WorkbenchLayout>
          {zoneIndex}
          <WorkbenchMain layout="span-inspector">
            {zoneQuery.isPending ? (
              <LoadingState title="Reading zone details…" />
            ) : (
              <ErrorState
                title={
                  zoneUnavailable
                    ? 'Zone is not available'
                    : 'Zone details could not be read'
                }
                description={
                  zoneReadError?.message ??
                  'The selected zone could not be read.'
                }
                retry={() => void zoneQuery.refetch()}
              />
            )}
          </WorkbenchMain>
        </WorkbenchLayout>
      </section>
    )
  }
  if (
    !selected &&
    (zoneSearch || kindFilter !== 'all' || serverFilter !== 'all')
  )
    return (
      <section className="page-surface">
        <WorkbenchLayout>
          {zoneIndex}
          <WorkbenchMain layout="span-inspector">
            {workspace.zonesPending ? (
              <LoadingState title="Reading zones…" />
            ) : workspace.zonesPartial || pagination.hasMore ? (
              <OperationalEmptyState
                title="No matching zones loaded"
                description="The zone list is incomplete. More zones may match these filters."
                actions={
                  <Button onClick={retryWorkspaceReads}>
                    Refresh zone list
                  </Button>
                }
              />
            ) : (
              <OperationalEmptyState
                title="No matching zones"
                description="Change the filters to see other zones."
              />
            )}
          </WorkbenchMain>
        </WorkbenchLayout>
      </section>
    )
  if (!selected && workspace.zonesPending)
    return <LoadingState title="Reading zones…" />
  if (!selected && pagination.hasMore) {
    return (
      <section className="page-surface">
        <WorkbenchLayout>
          {zoneIndex}
          <WorkbenchMain layout="span-inspector">
            <OperationalEmptyState
              title="No zones loaded"
              description="Load more zones from the index."
            />
          </WorkbenchMain>
        </WorkbenchLayout>
      </section>
    )
  }
  if (!selected && selectedServerId && workspace.groups.length > 0) {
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
                title={
                  workspace.zonesPartial
                    ? 'No zones loaded on this server'
                    : 'No zones on this server'
                }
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
    const unavailable = workspace.availableServers.length === 0
    const canRetry =
      unavailable || workspace.canRefresh || workspace.directory.isError
    return (
      <DnsEmptyState
        variant={unavailable ? 'unavailable' : 'empty'}
        partial={workspace.zonesPartial || !!workspace.refreshFailed}
        notice={
          workspace.skippedServers
            ? 'Some DNS connections could not be read.'
            : workspace.refreshFailed
              ? 'Zone list refresh failed.'
              : progress
        }
        canCreateZone={canCreateZone}
        environmentId={environmentId}
        onNewZone={openNewZone}
        refreshPending={workspace.refreshRequestPending}
        {...(canRetry && !workspace.zonesRefreshing
          ? { onRetry: retryWorkspaceReads }
          : {})}
      />
    )
  }

  if (!selected) return null
  const zone = zoneQuery.data
  const server = selected.server
  if (!zone || !server) return null
  const presentTypes = [
    ...new Set(listedRRsets.map((rrset) => rrset.type.toUpperCase())),
  ].sort()
  const presentCategories = [...new Set(presentTypes.map(rrCategory))].sort()
  const soa = listedRRsets.find(
    (rrset) =>
      rrset.type.toUpperCase() === 'SOA' &&
      rrset.name.toLowerCase() === zone.name.toLowerCase(),
  )
  const soaValues = parseRecord('SOA', soa?.records[0]?.content ?? '')
  const target = { environmentId, server, zone }
  const capabilities = zone.capabilities
  const settings = capabilities?.settings ?? []
  const canConfigure = canManage && settings.some((field) => !field.read_only)
  const canCreateRRset = creatableRecordTypes(capabilities).length > 0

  return (
    <WorkbenchViewport>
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
                  actions={canOperate ? (capabilities?.actions ?? []) : []}
                  refreshing={
                    workspace.refreshRequestPending ||
                    zoneQuery.isFetching ||
                    auditQuery.isFetching
                  }
                  canExport={zoneQuery.isSuccess}
                  actionPending={actionMutation.isPending}
                  onRefresh={() => {
                    workspace.refresh()
                    void invalidateZones(
                      queryClient,
                      environmentId,
                      server.id,
                      zone.id,
                    )
                  }}
                  onExport={() => setPreview({ kind: 'bind', server, zone })}
                  onZoneAction={(action) =>
                    operations.confirm({ ...target, kind: 'action', action })
                  }
                />
                {zoneQuery.isSuccess && settings.length > 0 ? (
                  <Button
                    variant="secondary"
                    onClick={() =>
                      operations.edit(
                        target,
                        canConfigure ? 'settings' : 'view-settings',
                      )
                    }
                  >
                    {canConfigure ? 'Configure' : 'View settings'}
                  </Button>
                ) : null}
                {canWriteRecords && canCreateRRset ? (
                  <Button onClick={() => operations.edit(target, 'new')}>
                    {individual ? '+ Record' : '+ RRset'}
                  </Button>
                ) : null}
              </>
            }
            summary={
              <MetricStrip>
                {zone.serial != null ? (
                  <MetricCell
                    label="Serial"
                    value={zone.serial}
                    compact
                    technical
                  />
                ) : null}
                <MetricCell
                  label={individual ? 'Records' : 'RRsets'}
                  value={
                    projectionReady
                      ? ((individual ? zone.record_count : zone.rrset_count) ??
                        listedRRsets.length)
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
                {workspace.skippedServers ? (
                  <div className="m-5">
                    <Alert variant="warn">
                      <AlertTitle>
                        Some server zones could not be read
                      </AlertTitle>
                      <AlertDescription>
                        One or more connections failed their last check, so this
                        list may be incomplete.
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
                ) : progress ? (
                  <p className="secondary-note m-5">{progress}</p>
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
                        the upstream zone.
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
                onValueChange: (value) => onSearchChange({ q: value, page: 1 }),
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
                  void onSearchChange({ type: value, page: 1 })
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
                  void onSearchChange({ category: value, page: 1 })
                },
              },
              ...(hasServingState
                ? [
                    {
                      id: 'dns-rr-state',
                      label: 'State',
                      type: 'select' as const,
                      value: rrStateFilter,
                      options: [
                        { value: 'all', label: 'Any state' },
                        { value: 'enabled', label: 'Enabled' },
                        { value: 'disabled', label: 'Disabled' },
                        { value: 'mixed', label: 'Mixed' },
                      ],
                      onValueChange: (value: string) => {
                        void onSearchChange({
                          state: value as DnsSearch['state'],
                          page: 1,
                        })
                      },
                    },
                  ]
                : []),
            ]}
            pagination={{
              summary: !projectionReady
                ? 'Record inventory incomplete'
                : filteredRRsets.length === 0
                  ? `No ${recordLabel}`
                  : `Showing ${currentRRsetPageIndex * rrsetPageSize + 1}–${Math.min((currentRRsetPageIndex + 1) * rrsetPageSize, filteredRRsets.length)} of ${filteredRRsets.length} entries`,
              pageSize: rrsetPageSize,
              pageSizeId: 'dns-rrset-page-size',
              onPageSizeChange: (value) => {
                void onSearchChange({ pageSize: value, page: 1 })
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
              pending: zoneQuery.isFetching,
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
                  ? `No ${recordLabel} match the current filters.`
                  : `The provider reports no ${recordLabel} in this zone.`}
              </div>
            ) : null}
          </DataPageShell>
        </WorkbenchMain>
        <WorkbenchInspector>
          <ZoneInspector
            environmentId={environmentId}
            entry={
              hideLinks
                ? { key: selected.key, server, zone }
                : { ...selected, zone }
            }
            copies={
              copies &&
              copies.length > 1 && (
                <ZoneCopies
                  copies={copies}
                  selectedKey={selected.key}
                  onSelect={selectZone}
                />
              )
            }
            canManage={canManage}
            canDelete={canDelete}
            onRetryDNSSEC={() =>
              void queryClient.invalidateQueries({
                queryKey: zoneQueryOptions(
                  environmentId,
                  server.id,
                  zone.id,
                  detailServer,
                ).queryKey,
                exact: true,
              })
            }
            dnssecMutation={dnssecMutation}
            onToggleDNSSEC={(enabled) =>
              operations.confirm({ ...target, kind: 'dnssec', enabled })
            }
            onViewDNSSEC={() => {
              if (zone.dnssec_details)
                setPreview({ kind: 'dnssec', server, zone })
            }}
            soa={soa}
            soaValues={soaValues}
            onEditSOA={
              soa && 'published' in soa
                ? undefined
                : () => operations.edit(target, soa ?? 'soa-new')
            }
            auditQuery={auditQuery}
            onDeleteZone={() =>
              operations.confirm({ ...target, kind: 'zone-delete' })
            }
          />
        </WorkbenchInspector>
      </WorkbenchLayout>
      <DialogRoot
        open={Boolean(bindPreview)}
        onOpenChange={(open) => {
          if (!open) setPreview(null)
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
              onClick={() => setPreview(null)}
            >
              Close
            </Button>
            <Button
              type="button"
              onClick={() => {
                if (bindPreview) downloadBindZone(bindPreview)
                setPreview(null)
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
          if (!open) setPreview(null)
        }}
      >
        <SheetContent>
          <SheetHeader>
            <SheetTitle>DNSSEC details — {zone.name}</SheetTitle>
          </SheetHeader>
          <SheetBody>
            <div className="px-5 py-4">
              {dnssecDetails ? (
                <DNSSECKeyDetails dnssec={dnssecDetails} />
              ) : null}
            </div>
          </SheetBody>
          <SheetFooter>
            <Button
              type="button"
              variant="secondary"
              onClick={() => setPreview(null)}
            >
              Close
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </WorkbenchViewport>
  )
}

function rrsetState(
  rrset: Pick<RRset, 'records'>,
): 'enabled' | 'disabled' | 'mixed' | undefined {
  if (rrset.records.some((record) => record.disabled === undefined))
    return undefined
  const disabled = rrset.records.filter((record) => record.disabled).length
  return disabled === 0
    ? 'enabled'
    : disabled === rrset.records.length
      ? 'disabled'
      : 'mixed'
}
