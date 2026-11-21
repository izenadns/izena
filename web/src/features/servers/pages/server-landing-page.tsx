import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { LoadingState } from '@/components/feedback/loading-state'
import { OperationalEmptyState } from '@/components/feedback/operational-empty-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { InspectorSection } from '@/components/layout/inspector-section'
import { MetricCell, MetricStrip } from '@/components/data-display/metric-strip'
import { RecentActivityEntry } from '@/components/data-display/recent-activity-entry'
import { RecentActivityPanel } from '@/components/data-display/recent-activity-panel'
import {
  ResourceIndex,
  ResourceIndexItem,
} from '@/components/collections/resource-index'
import { SearchFilterBar } from '@/components/collections/search-filter-bar'
import { StatusMark } from '@/components/feedback/status-mark'
import {
  WorkbenchInspector,
  WorkbenchLayout,
  WorkbenchMain,
} from '@/components/layout/workbench-layout'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import { TableActions } from '@/components/ui/table'
import { AuditTrailLink } from '@/features/audit/components/audit-trail-link'
import { auditResourceLabel, auditStatusTone } from '@/features/audit/display'
import { useServerAudit } from '@/features/audit/queries'
import { useEnvironmentCatalog } from '@/features/environments/queries'
import type { ServerSearch } from '@/features/servers/search'
import type { Zone } from '@/features/zones/api'
import { ZonePageControl } from '@/features/zones/components/zone-page-control'
import { ZoneRecordCount } from '@/features/zones/components/zone-record-count'
import { useZonePages } from '@/features/zones/hooks/use-zone-pages'
import { availableZoneKinds } from '@/features/zones/zone-kinds'
import { useToast } from '@/components/feedback/use-toast'
import { isApiError } from '@/lib/api/errors'
import {
  sortingSearch,
  tablePagination,
  tableSorting,
} from '@/lib/routing/table-search'
import { Link, useParams } from '@tanstack/react-router'
import {
  createColumnHelper,
  createPaginatedRowModel,
  createSortedRowModel,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  rowSortingFeature,
  sortFn_basic,
  sortFn_text,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { Server } from '../api'
import { NoServersState } from '../components/no-servers-state'
import { ServerActionButtons } from '../components/server-action-buttons'
import { ServerConnectionSection } from '../components/server-connection-section'
import { ServerFormSheet } from '../components/server-form-sheet'
import {
  useDeleteServer,
  useServerInventory,
  useTestServer,
  useTestServers,
} from '../queries'
import {
  formatProbeAge,
  formatProbeDate,
  isServerReadEligible,
  serverConnectionStatus,
} from '../status'

const zoneTableFeatures = tableFeatures({
  columnMeta: metaHelper<DataTableColumnMeta>(),
  rowPaginationFeature,
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { text: sortFn_text, basic: sortFn_basic },
  paginatedRowModel: createPaginatedRowModel(),
})

const zoneColumnHelper = createColumnHelper<typeof zoneTableFeatures, Zone>()

const emptyZones: Zone[] = []

type ServerLandingPageProps = {
  search: ServerSearch
  onSearchChange: (patch: Partial<ServerSearch>) => void
  onSelectedServerChange: (serverId: string | undefined) => void
}

type ServerEditor = {
  environmentId: string
  server?: Server
  onSaved: () => void
}

export function ServerLandingPage(props: ServerLandingPageProps) {
  const [editor, setEditor] = useState<ServerEditor | null>(null)
  return (
    <>
      <ServerLandingContent {...props} onOpenEditor={setEditor} />
      {editor ? (
        <ServerFormSheet {...editor} onClose={() => setEditor(null)} />
      ) : null}
    </>
  )
}

function ServerLandingContent({
  search: view,
  onSearchChange,
  onSelectedServerChange,
  onOpenEditor,
}: ServerLandingPageProps & {
  onOpenEditor: (editor: ServerEditor) => void
}) {
  const { environmentId } = useParams({ strict: false })
  const selectedServerId = view.server
  const notify = useToast()
  const serverSearch = view.serverQ
  const zoneSearch = view.q
  const zoneKind = view.kind
  const zonePagination = tablePagination(view)
  const zoneSorting = tableSorting(view.sort)
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])
  const [serverToRemove, setServerToRemove] = useState<{
    server: Server
    environmentId: string
    environmentName: string
    location: string
  } | null>(null)
  const currentView = useRef<{
    environmentId: string | undefined
    selection: string | undefined
    onSelectedServerChange: typeof onSelectedServerChange
  } | null>(null)
  useLayoutEffect(() => {
    currentView.current = {
      environmentId,
      selection: selectedServerId,
      onSelectedServerChange,
    }
    return () => {
      currentView.current = null
    }
  }, [environmentId, selectedServerId, onSelectedServerChange])

  const serversQuery = useServerInventory(environmentId ?? '')
  const servers = serversQuery.data?.items ?? []
  const serverQuery = serverSearch.trim().toLowerCase()
  const filteredServers = serverQuery
    ? servers.filter((server) =>
        [
          server.name,
          ...Object.values(server.settings),
          server.discovered_version,
          server.discovered_daemon_type,
        ].some((value) => value?.toLowerCase().includes(serverQuery)),
      )
    : servers
  const active = selectedServerId
    ? servers.find((server) => server.id === selectedServerId)
    : servers[0]
  const catalog = useEnvironmentCatalog()
  const environment = catalog.data?.items.find(
    (entry) => entry.id === environmentId,
  )
  const zoneReadsEnabled = Boolean(
    active && isServerReadEligible(active.last_test_status),
  )
  const zonePages = useZonePages(environmentId ?? '', [
    zoneReadsEnabled ? (active?.id ?? '') : '',
  ])[0]!
  const zonesQuery = zonePages.first
  const auditQuery = useServerAudit(
    environment?.role ? (environmentId ?? '') : '',
    active?.id ?? '',
    {
      limit: 5,
    },
  )
  const test = useTestServer()
  const testAll = useTestServers()
  const testingAll = testAll.isPending
  const connectionCheckBusy = testingAll || test.isPending
  const remove = useDeleteServer()
  const canCreate =
    environment?.role === 'owner' || environment?.role === 'admin'
  const canManage = active?.role === 'owner' || active?.role === 'admin'
  const manageableServers = servers.filter(
    (server) => server.role === 'owner' || server.role === 'admin',
  )

  const auditEvents = auditQuery.data?.items ?? []
  const activeZones = zonesQuery.data ? zonePages.items : emptyZones
  const zonesIncomplete = zonePages.pagination.hasMore
  const zoneInventoryUnavailable =
    zonesQuery.isError && (!zonesQuery.data || !zonePages.readable)
  const filteredZones = useMemo(
    () =>
      activeZones.filter((zone) => {
        if (zoneKind !== 'all' && zone.kind !== zoneKind) return false
        return zone.name.toLowerCase().includes(zoneSearch.trim().toLowerCase())
      }),
    [activeZones, zoneKind, zoneSearch],
  )
  const showSOASerial = activeZones.some((zone) => zone.serial != null)
  const activeServerId = active?.id
  const zoneColumns = useMemo(
    () =>
      zoneColumnHelper.columns([
        zoneColumnHelper.accessor('name', {
          sortFn: 'text',
          header: 'Zone',
          cell: ({ row }) => {
            const zone = row.original

            return (
              <span className="font-mono text-[12px] whitespace-nowrap">
                {zone.name}
              </span>
            )
          },
        }),
        zoneColumnHelper.accessor('kind', {
          sortFn: 'text',
          header: () => <span className="whitespace-nowrap">Type</span>,
          cell: ({ row }) => {
            const zone = row.original

            return zone.kind
          },
          meta: {
            head: { align: 'right' },
            cell: { align: 'right', variant: 'muted-small' },
            width: 'intrinsic',
          },
        }),
        ...(showSOASerial
          ? [
              zoneColumnHelper.accessor((zone) => zone.serial ?? undefined, {
                id: 'serial',
                sortFn: 'basic',
                sortUndefined: 'last',
                header: () => (
                  <span className="whitespace-nowrap">SOA serial</span>
                ),
                cell: ({ row }) => {
                  const zone = row.original

                  return zone.serial ?? '—'
                },
                meta: {
                  head: { align: 'right' },
                  cell: { align: 'right', variant: 'mono' },
                  width: 'intrinsic',
                },
              }),
            ]
          : []),
        zoneColumnHelper.accessor((zone) => zone.dnssec ?? undefined, {
          id: 'dnssec',
          sortFn: 'basic',
          sortUndefined: 'last',
          header: () => <span className="whitespace-nowrap">DNSSEC</span>,
          cell: ({ row }) => {
            const zone = row.original
            const dnssecLabel =
              zone.dnssec == null
                ? zone.dnssec_unavailable
                  ? 'Unavailable'
                  : 'Unknown'
                : zone.dnssec
                  ? 'Signed'
                  : 'Unsigned'
            return (
              <div className="flex justify-end">
                <StatusMark
                  label={dnssecLabel}
                  tone={
                    zone.dnssec === null || zone.dnssec === undefined
                      ? 'muted'
                      : zone.dnssec
                        ? 'success'
                        : 'warning'
                  }
                />
              </div>
            )
          },
          meta: {
            head: { align: 'right' },
            cell: { align: 'right' },
            width: 'intrinsic',
          },
        }),
        zoneColumnHelper.display({
          id: 'rrsets',
          header: () => <span className="whitespace-nowrap">RRsets</span>,
          cell: ({ row }) => (
            <ZoneRecordCount
              environmentId={environmentId!}
              serverId={activeServerId!}
              zone={row.original}
              measure="rrsets"
            />
          ),
          meta: {
            head: { align: 'right' },
            cell: { align: 'right', variant: 'mono' },
            width: 'intrinsic',
          },
        }),
        zoneColumnHelper.display({
          id: 'records',
          header: () => <span className="whitespace-nowrap">Records</span>,
          cell: ({ row }) => (
            <ZoneRecordCount
              environmentId={environmentId!}
              serverId={activeServerId!}
              zone={row.original}
              measure="records"
            />
          ),
          meta: {
            head: { align: 'right' },
            cell: { align: 'right', variant: 'mono' },
            width: 'intrinsic',
          },
        }),
        zoneColumnHelper.display({
          id: 'actions',
          cell: ({ row }) => {
            const zone = row.original

            return (
              <TableActions>
                <Button asChild size="compact" variant="outline">
                  <Link
                    to="/environments/$environmentId/zones"
                    params={{ environmentId: environmentId! }}
                    search={{ server: activeServerId!, zone: zone.id }}
                  >
                    Edit
                  </Link>
                </Button>
              </TableActions>
            )
          },
          meta: {
            head: { column: 'actions', align: 'right' },
            cell: { align: 'right' },
            width: 'intrinsic',
          },
        }),
      ]),
    [environmentId, activeServerId, showSOASerial],
  )
  const zonesTable = useTable({
    features: zoneTableFeatures,
    data: filteredZones,
    columns: zoneColumns,
    getRowId: (zone) => zone.id,
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, zonePagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
    autoResetPageIndex: false,
    state: { pagination: zonePagination, sorting: zoneSorting },
    onSortingChange: (updater) => {
      onSearchChange({
        sort: sortingSearch(functionalUpdate(updater, zoneSorting)),
        page: 1,
      })
    },
    sortDescFirst: false,
    enableSortingRemoval: false,
    enableMultiSort: false,
  })
  const lastZonePageIndex = Math.max(0, zonesTable.getPageCount() - 1)
  useEffect(() => {
    if (zonesQuery.isSuccess && zonePagination.pageIndex > lastZonePageIndex)
      onSearchChange({ page: lastZonePageIndex + 1 })
  }, [
    zonesQuery.isSuccess,
    zonePagination.pageIndex,
    lastZonePageIndex,
    onSearchChange,
  ])

  const openForm = (environmentId: string, server?: Server) =>
    onOpenEditor({
      environmentId,
      ...(server ? { server } : {}),
      onSaved: () => test.reset(),
    })

  if (!environmentId || serversQuery.isPending)
    return <LoadingState title="Loading servers…" />

  if (serversQuery.isError) {
    const error = serversQuery.error
    if (isApiError(error) && error.status === 403)
      return (
        <ForbiddenState
          title="Server administration is restricted"
          description="Your current permissions do not include a readable server connection."
        />
      )
    return (
      <ErrorState
        title="Servers could not be loaded"
        description={
          isApiError(error)
            ? error.message
            : 'The server service could not return these connections.'
        }
        retry={() => {
          void serversQuery.refetch()
          void catalog.refetch()
        }}
      />
    )
  }

  if (!active && selectedServerId)
    return (
      <OperationalEmptyState
        title="Server is not available"
        description="The requested connection could not be found in this environment."
        actions={
          <>
            <Button onClick={() => onSelectedServerChange(undefined)}>
              Choose a server
            </Button>
            <Button
              variant="outline"
              onClick={() => void serversQuery.refetch()}
            >
              Refresh servers
            </Button>
          </>
        }
      />
    )

  if (!active)
    return (
      <NoServersState
        canManage={canCreate}
        action={
          <Button onClick={() => openForm(environmentId)}>
            Configure server
          </Button>
        }
      />
    )

  const activeServerReadEligible = zoneReadsEnabled
  const runTest = () => {
    if (!canManage || connectionCheckBusy) return
    test.reset()
    testAll.reset()
    const name = active.name
    void test
      .mutateAsync({ environmentId, serverId: active.id })
      .then((result) => {
        if (!currentView.current) return
        notify({
          title:
            result.status === 'passed'
              ? 'Connection passed'
              : 'Connection failed',
          description: name,
        })
      })
      .catch(() => undefined)
  }
  const runAllTests = async () => {
    if (connectionCheckBusy || manageableServers.length === 0) return
    test.reset()
    await testAll.mutateAsync({
      environmentId,
      serverIds: manageableServers.map((server) => server.id),
    })
    if (currentView.current) notify({ title: 'Connection checks complete' })
  }
  const openConfigure = () => {
    openForm(environmentId, active)
  }
  const testBelongsToActive = test.variables?.serverId === active.id
  const bulkProbeFailure =
    testAll.variables?.environmentId === environmentId
      ? testAll.data?.find(({ serverId }) => serverId === active.id)
      : undefined
  const testError = testBelongsToActive ? test.error : bulkProbeFailure?.error
  const removeServer = async () => {
    if (!serverToRemove) return
    const target = serverToRemove
    try {
      await remove.mutateAsync({
        environmentId: target.environmentId,
        serverId: target.server.id,
      })
      setServerToRemove(null)
      const view = currentView.current
      if (
        view?.environmentId === target.environmentId &&
        view.selection === target.server.id &&
        window.location.href === target.location
      ) {
        view.onSelectedServerChange(undefined)
      }
    } catch {
      // Keep the confirmation open so a failed request remains actionable.
    }
  }
  const serverIndex = (
    <ResourceIndex
      label="Configured servers"
      controls={
        <SearchFilterBar
          layout="sidebar"
          filters={[
            {
              id: 'servers-search',
              label: 'Search',
              type: 'text',
              value: serverSearch,
              placeholder: 'name, endpoint, ID…',
              onValueChange: (value) => {
                onSearchChange({ serverQ: value })
              },
            },
          ]}
          summary={`${filteredServers.length} / ${servers.length} servers`}
          {...(serverSearch
            ? { onClearFilters: () => onSearchChange({ serverQ: '' }) }
            : {})}
        />
      }
      footer={
        <div className="space-y-2">
          {manageableServers.length > 0 ? (
            <Button
              width="full"
              variant="outline"
              disabled={connectionCheckBusy}
              onClick={() => void runAllTests()}
            >
              {testingAll ? 'Checking…' : 'Check all'}
            </Button>
          ) : null}
          {canCreate ? (
            <Button width="full" onClick={() => openForm(environmentId)}>
              + Add server
            </Button>
          ) : null}
        </div>
      }
    >
      {filteredServers.length ? (
        filteredServers.map((server) => {
          const on = server.id === active.id
          const connection = serverConnectionStatus(
            server.last_test_status,
            server.last_test_code,
          )
          const checkAge = server.last_test_status
            ? formatProbeAge(server.last_tested_at, now)
            : undefined
          return (
            <ResourceIndexItem
              key={server.id}
              title={server.name}
              status={{ tone: connection.variant, label: connection.label }}
              metadata={[
                connection.label,
                checkAge ? `Checked ${checkAge}` : null,
              ]}
              detail={
                <>
                  {server.provider_name ?? 'DNS provider'}
                  {server.discovered_version ? (
                    <>
                      {' '}
                      <span className="mono">{server.discovered_version}</span>
                    </>
                  ) : null}
                </>
              }
              selected={on}
              onClick={() => {
                onSelectedServerChange(server.id)
              }}
            />
          )
        })
      ) : (
        <div className="text-text-muted border-border border-b px-4 py-5 text-[12px]">
          No servers match this search.
        </div>
      )}
    </ResourceIndex>
  )

  return (
    <section className="page-surface workbench-viewport">
      <WorkbenchLayout>
        {serverIndex}
        <WorkbenchMain>
          <DataPageShell
            scrollMode="workbench"
            title={active.name}
            actions={
              <ServerActionButtons
                canManage={Boolean(canManage)}
                testPending={connectionCheckBusy}
                onTest={runTest}
                onConfigure={openConfigure}
              />
            }
            summary={
              <MetricStrip>
                <MetricCell
                  label={zonesIncomplete ? 'Zones loaded' : 'Zones'}
                  value={
                    activeServerReadEligible && zonesQuery.isSuccess
                      ? activeZones.length
                      : '—'
                  }
                  compact
                />
                <MetricCell
                  label="DNSSEC configured"
                  value={
                    activeServerReadEligible && zonesQuery.isSuccess
                      ? activeZones.some(
                          (zone) => typeof zone.dnssec !== 'boolean',
                        )
                        ? 'Unknown'
                        : `${activeZones.filter((zone) => zone.dnssec === true).length} / ${activeZones.length}${zonesIncomplete ? ' loaded' : ''}`
                      : '—'
                  }
                  compact
                />
                <MetricCell
                  label="Version"
                  value={active.discovered_version ?? 'Not discovered'}
                  compact
                  technical
                />
                <MetricCell
                  label="Last check"
                  value={formatProbeDate(active.last_tested_at)}
                  compact
                />
              </MetricStrip>
            }
            filters={[
              {
                id: 'server-zone-search',
                label: 'Search',
                type: 'text',
                value: zoneSearch,
                placeholder: 'zone name…',
                onValueChange: (value) => {
                  onSearchChange({ q: value, page: 1 })
                },
                span: 'two',
              },
              {
                id: 'server-zone-kind',
                label: 'Type',
                type: 'select',
                value: zoneKind,
                options: [
                  { value: 'all', label: 'All types' },
                  ...availableZoneKinds(activeZones, zoneKind),
                ],
                onValueChange: (value) => {
                  onSearchChange({
                    kind: value as ServerSearch['kind'],
                    page: 1,
                  })
                },
              },
            ]}
            pagination={{
              summary: !activeServerReadEligible
                ? 'Zone reads unavailable'
                : zonesQuery.isPending
                  ? 'Loading zones…'
                  : zoneInventoryUnavailable
                    ? 'Zones unavailable'
                    : filteredZones.length === 0
                      ? zoneSearch || zoneKind !== 'all'
                        ? `No matching${zonesIncomplete ? ' loaded' : ''} zones`
                        : zonesIncomplete
                          ? 'No zones loaded'
                          : 'No zones'
                      : `Showing ${zonePagination.pageIndex * zonePagination.pageSize + 1}–${Math.min((zonePagination.pageIndex + 1) * zonePagination.pageSize, filteredZones.length)} of ${filteredZones.length}${zonesIncomplete ? ' loaded' : ''}`,
              pageSize: zonePagination.pageSize,
              pageSizeId: 'server-zone-page-size',
              onPageSizeChange: (pageSize) =>
                onSearchChange({ page: 1, pageSize }),
              clearFiltersDisabled:
                !zoneSearch &&
                zoneKind === 'all' &&
                zonePagination.pageIndex === 0,
              onClearFilters: () => {
                onSearchChange({ q: '', kind: 'all', page: 1 })
              },
              canPrevious: zonesTable.getCanPreviousPage(),
              canNext: zonesTable.getCanNextPage(),
              pending: zonesQuery.isFetching,
              continuation: (
                <ZonePageControl pagination={zonePages.pagination} />
              ),
              onPrevious: () => zonesTable.previousPage(),
              onNext: () => zonesTable.nextPage(),
            }}
          >
            {!activeServerReadEligible ? (
              <div className="page-body-copy">
                Zone reads are paused after the last failed connection probe.{' '}
                {canManage
                  ? 'Test the connection to try again.'
                  : 'Ask an owner or administrator to test the connection.'}
              </div>
            ) : zonesQuery.isPending ? (
              <div className="page-body-copy">Reading zones…</div>
            ) : zoneInventoryUnavailable ? (
              <div className="page-body-copy">
                <p>Zones could not be read from this connection.</p>
                <div className="mt-3">
                  <Button
                    variant="outline"
                    onClick={() => void zonesQuery.refetch()}
                  >
                    Try again
                  </Button>
                </div>
              </div>
            ) : (
              <>
                {zonesQuery.isError ? (
                  <div className="page-body-copy" role="alert">
                    Zones could not be refreshed. Showing the last-read zones.{' '}
                    <Button
                      variant="outline"
                      onClick={() => void zonesQuery.refetch()}
                    >
                      Try again
                    </Button>
                  </div>
                ) : null}
                {filteredZones.length ? (
                  <DataTable
                    table={zonesTable}
                    scrollParent="desktop"
                    sticky="desktop"
                  />
                ) : (
                  <div className="page-message border-border border-b">
                    {activeZones.length
                      ? `No${zonesIncomplete ? ' loaded' : ''} zones match the current filters.`
                      : zonesIncomplete
                        ? 'Load more zones to continue browsing this connection.'
                        : 'The provider reports no zones for this connection.'}
                  </div>
                )}
              </>
            )}
          </DataPageShell>
        </WorkbenchMain>

        <WorkbenchInspector>
          <ServerConnectionSection server={active} testError={testError} />
          {environment?.role ? (
            <RecentActivityPanel
              action={
                <AuditTrailLink
                  environmentId={environmentId}
                  serverId={active.id}
                  size="compact"
                  variant="outline"
                />
              }
              loading={
                auditQuery.isPending ? (
                  <p className="text-text-faint">Loading activity…</p>
                ) : undefined
              }
              error={
                auditQuery.isError ? (
                  <p className="text-text-faint">Activity is unavailable.</p>
                ) : undefined
              }
              empty="No recorded activity."
            >
              {auditEvents.length > 0 ? (
                <div className="space-y-3">
                  {auditEvents.slice(0, 5).map((event) => (
                    <RecentActivityEntry
                      key={event.id}
                      timestamp={event.created_at}
                      action={event.action}
                      resource={auditResourceLabel(event)}
                      tone={auditStatusTone(event.status)}
                    />
                  ))}
                </div>
              ) : null}
            </RecentActivityPanel>
          ) : null}
          {canManage ? (
            <InspectorSection title="Remove server">
              <p className="text-text-muted text-[11px] leading-relaxed">
                Removes this connection from Izena. DNS zones remain at the
                provider.
              </p>
              <div className="mt-3">
                <Button
                  width="full"
                  variant="outline-destructive"
                  onClick={() =>
                    setServerToRemove({
                      server: active,
                      environmentId,
                      environmentName: environment?.name ?? 'this environment',
                      location: window.location.href,
                    })
                  }
                >
                  Remove server
                </Button>
              </div>
            </InspectorSection>
          ) : null}
        </WorkbenchInspector>
      </WorkbenchLayout>

      <ConfirmDialog
        open={Boolean(serverToRemove)}
        onOpenChange={(open) => {
          if (!open && !remove.isPending) {
            remove.reset()
            setServerToRemove(null)
          }
        }}
        title="Remove server?"
        content={
          <span className="[overflow-wrap:anywhere]">
            This removes {serverToRemove?.server.name ?? 'this server'} from{' '}
            {serverToRemove?.environmentName ?? 'its environment'}, including
            its configuration and stored credentials. DNS zones are untouched.
          </span>
        }
        confirmLabel="Remove server"
        pendingLabel="Removing…"
        pending={remove.isPending}
        error={
          remove.isError
            ? isApiError(remove.error)
              ? remove.error.message
              : 'Refresh the server list and try again.'
            : undefined
        }
        onConfirm={removeServer}
      />
    </section>
  )
}
