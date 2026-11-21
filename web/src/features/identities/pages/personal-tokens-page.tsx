import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import {
  canChangeToken,
  TokenStatusMark,
} from '@/features/identities/components/token-status-mark'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import { TableActions } from '@/components/ui/table'
import { useAuthSession } from '@/features/auth/queries'
import { environmentCatalogQueryOptions } from '@/features/environments/queries'
import { type PersonalToken } from '@/features/identities/api'
import { TokenGrantsSheet } from '@/features/identities/components/token-grants-sheet'
import { PersonalTokenIssueSheet } from '../components/personal-token-issue-sheet'
import {
  useDeletePersonalToken,
  usePersonalTokens,
  useSetPersonalTokenStatus,
} from '@/features/identities/queries'
import type { TokenSearch } from '@/features/identities/token-search'
import { serverQueryOptions } from '@/features/servers/queries'
import { zoneMetadataQueryOptions } from '@/features/zones/queries'
import { tablePagination } from '@/lib/routing/table-search'
import { useQueries, useQuery } from '@tanstack/react-query'
import {
  createColumnHelper,
  createPaginatedRowModel,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useEffect, useMemo, useState } from 'react'

const tokenTableFeatures = tableFeatures({
  rowPaginationFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
  paginatedRowModel: createPaginatedRowModel(),
})

const tokenColumn = createColumnHelper<
  typeof tokenTableFeatures,
  PersonalToken
>()

function personalTokenGrantScope(
  grant: PersonalToken['grants'][number],
  environments: { id: string; name: string }[],
  serverNames: ReadonlyMap<string, string>,
  zoneNames: ReadonlyMap<string, string>,
) {
  const environmentName =
    environments.find((item) => item.id === grant.environment_id)?.name ??
    `Unavailable environment · ${grant.environment_id}`
  const serverName =
    serverNames.get(`${grant.environment_id}:${grant.server_id}`) ??
    `Unavailable server · ${grant.server_id}`
  if (grant.zone_id) {
    const zoneName = zoneNames.get(
      `${grant.environment_id}:${grant.server_id}:${grant.zone_id}`,
    )
    return `${environmentName} · ${serverName} · ${zoneName ?? `Unavailable zone · ${grant.zone_id}`}`
  }
  if (grant.server_id) return `${environmentName} · ${serverName} · All zones`
  return `${environmentName} · All zones`
}

function personalTokenGrantSummary(
  token: PersonalToken,
  environments: { id: string; name: string }[],
  serverNames: ReadonlyMap<string, string>,
  zoneNames: ReadonlyMap<string, string>,
) {
  return (
    token.grants
      .map(
        (grant) =>
          `${grant.role} · ${personalTokenGrantScope(grant, environments, serverNames, zoneNames)}`,
      )
      .join('; ') || 'Inherited · All current access'
  )
}

export function PersonalTokensPage({
  search: view,
  onSearchChange,
}: {
  search: TokenSearch
  onSearchChange: (patch: Partial<TokenSearch>) => void
}) {
  const session = useAuthSession()
  const userId = session.data?.user_id ?? ''
  const environments = useQuery(environmentCatalogQueryOptions())
  const tokens = usePersonalTokens(userId)
  const search = view.q
  const searchTerm = search.trim().toLowerCase()
  const stateFilter = view.state
  const pagination = tablePagination(view)
  const { pageIndex, pageSize } = pagination
  const tokensByState = useMemo(
    () =>
      (tokens.data ?? []).filter(
        (token) => stateFilter === 'all' || token.status === stateFilter,
      ),
    [stateFilter, tokens.data],
  )
  const grantsForNameReads = useMemo(() => {
    const namePage = Math.min(
      pageIndex,
      Math.max(0, Math.ceil(tokensByState.length / pageSize) - 1),
    )
    const candidates = searchTerm
      ? tokensByState
      : tokensByState.slice(namePage * pageSize, (namePage + 1) * pageSize)
    return candidates
      .flatMap((token) => token.grants)
      .filter((grant) =>
        environments.data?.items.some(
          (environment) => environment.id === grant.environment_id,
        ),
      )
  }, [environments.data, pageIndex, pageSize, searchTerm, tokensByState])
  const tokenZoneRefs = useMemo(
    () => [
      ...new Map(
        grantsForNameReads
          .filter((grant) => grant.server_id && grant.zone_id)
          .map((grant) => [
            `${grant.environment_id}:${grant.server_id}:${grant.zone_id}`,
            {
              environmentId: grant.environment_id,
              serverId: grant.server_id!,
              zoneId: grant.zone_id!,
            },
          ]),
      ).values(),
    ],
    [grantsForNameReads],
  )
  const tokenZoneQueries = useQueries({
    queries: tokenZoneRefs.map(({ environmentId, serverId, zoneId }) =>
      zoneMetadataQueryOptions(environmentId, serverId, zoneId),
    ),
    combine: (results) => ({
      data: results.map((query) => query.data),
      isPending: results.some((query) => query.isPending),
    }),
  })
  const tokenServerRefs = useMemo(
    () => [
      ...new Map(
        grantsForNameReads
          .filter((grant) => grant.server_id)
          .map((grant) => [
            `${grant.environment_id}:${grant.server_id}`,
            { environmentId: grant.environment_id, serverId: grant.server_id! },
          ]),
      ).values(),
    ],
    [grantsForNameReads],
  )
  const tokenServerQueries = useQueries({
    queries: tokenServerRefs.map(({ environmentId, serverId }) =>
      serverQueryOptions(environmentId, serverId),
    ),
    combine: (results) => ({
      data: results.map((query) => query.data),
      isPending: results.some((query) => query.isPending),
    }),
  })
  const serverNames = useMemo(
    () =>
      new Map(
        tokenServerRefs.flatMap(({ environmentId, serverId }, index) => {
          const server = tokenServerQueries.data[index]
          return server
            ? [[`${environmentId}:${serverId}`, server.name] as const]
            : []
        }),
      ),
    [tokenServerRefs, tokenServerQueries.data],
  )
  const zoneNames = useMemo(
    () =>
      new Map(
        tokenZoneRefs.flatMap(({ environmentId, serverId, zoneId }, index) => {
          const zone = tokenZoneQueries.data[index]
          return zone
            ? [[`${environmentId}:${serverId}:${zoneId}`, zone.name] as const]
            : []
        }),
      ),
    [tokenZoneRefs, tokenZoneQueries.data],
  )
  const searchPending =
    Boolean(searchTerm) &&
    ((environments.isPending &&
      tokensByState.some((token) => token.grants.length > 0)) ||
      tokenServerQueries.isPending ||
      tokenZoneQueries.isPending)
  const resultsPending = tokens.isPending || (tokens.isSuccess && searchPending)
  const filteredTokens = tokensByState.filter((token) => {
    if (!searchTerm) return true
    return `${token.name} ${personalTokenGrantSummary(token, environments.data?.items ?? [], serverNames, zoneNames)} ${token.status}`
      .toLowerCase()
      .includes(searchTerm)
  })
  const setStatus = useSetPersonalTokenStatus(userId)
  const { mutate: changeTokenStatus } = setStatus
  const deleteToken = useDeletePersonalToken(userId)
  const pending = setStatus.isPending || deleteToken.isPending
  const [issueOpen, setIssueOpen] = useState(false)
  const [editToken, setEditToken] = useState<PersonalToken | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<{
    id: string
    name: string
  } | null>(null)
  const tokenColumns = useMemo(
    () =>
      tokenColumn.columns([
        tokenColumn.accessor('name', {
          header: 'Token',
          cell: ({ row }) => {
            const token = row.original

            return <span className="font-semibold">{token.name}</span>
          },
        }),
        tokenColumn.display({
          id: 'role',
          header: 'Role',
          cell: ({ row }) => {
            const token = row.original
            return token.grants.length ? (
              <ul className="grid gap-1">
                {token.grants.map((grant) => (
                  <li
                    key={`${grant.environment_id}:${grant.server_id ?? ''}:${grant.zone_id ?? ''}:${grant.role}`}
                    className="flex min-h-6 items-center whitespace-nowrap"
                  >
                    <Badge>{grant.role}</Badge>
                  </li>
                ))}
              </ul>
            ) : (
              <Badge>Inherited</Badge>
            )
          },
        }),
        tokenColumn.display({
          id: 'scope',
          header: 'Scope',
          cell: ({ row }) => {
            const token = row.original
            return token.grants.length ? (
              <ul className="grid gap-1">
                {token.grants.map((grant) => (
                  <li
                    key={`${grant.environment_id}:${grant.server_id ?? ''}:${grant.zone_id ?? ''}:${grant.role}`}
                    className="flex min-h-6 items-center whitespace-nowrap"
                  >
                    {personalTokenGrantScope(
                      grant,
                      environments.data?.items ?? [],
                      serverNames,
                      zoneNames,
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              'All current access'
            )
          },
          meta: { cell: { variant: 'muted' } },
        }),
        tokenColumn.accessor('status', {
          header: 'State',
          cell: ({ row }) => <TokenStatusMark status={row.original.status} />,
          meta: { cell: { variant: 'muted' } },
        }),
        tokenColumn.display({
          id: 'actions',
          cell: ({ row }) => {
            const token = row.original

            return (
              <TableActions>
                {canChangeToken(token.status) && (
                  <>
                    <Button
                      size="compact"
                      variant="outline"
                      disabled={pending}
                      onClick={() => setEditToken(token)}
                    >
                      Edit
                    </Button>
                    <Button
                      size="compact"
                      variant="outline"
                      disabled={pending}
                      onClick={() =>
                        changeTokenStatus({
                          tokenId: token.id,
                          enabled: token.status === 'disabled',
                        })
                      }
                    >
                      {token.status === 'disabled' ? 'Enable' : 'Disable'}
                    </Button>
                  </>
                )}
                <Button
                  size="compact"
                  variant="destructive"
                  disabled={pending}
                  onClick={() =>
                    setDeleteTarget({ id: token.id, name: token.name })
                  }
                >
                  Delete
                </Button>
              </TableActions>
            )
          },
          meta: {
            head: { align: 'right', column: 'actions' },
            cell: { align: 'right' },
          },
        }),
      ]),
    [
      environments.data?.items,
      serverNames,
      zoneNames,
      pending,
      changeTokenStatus,
    ],
  )
  const table = useTable({
    features: tokenTableFeatures,
    columns: tokenColumns,
    data: filteredTokens,
    getRowId: (token) => token.id,
    state: { pagination },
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
    if (tokens.isSuccess && !searchPending && currentPageIndex !== pageIndex)
      onSearchChange({ page: currentPageIndex + 1 })
  }, [
    tokens.isSuccess,
    searchPending,
    currentPageIndex,
    pageIndex,
    onSearchChange,
  ])

  return (
    <PageViewport>
      {/* Keep mounted to retain canceled drafts and pending-operation blocking. */}
      <PersonalTokenIssueSheet
        userId={userId}
        open={issueOpen}
        onClose={() => setIssueOpen(false)}
        mutationPending={pending}
      />

      <DataPageShell
        title="Personal tokens"
        actions={
          <Button onClick={() => setIssueOpen(true)} disabled={pending}>
            Issue personal token
          </Button>
        }
        notices={
          setStatus.isError ? (
            <MutationErrorAlert
              failed={setStatus.isError}
              error={setStatus.error}
              title="Token update failed"
              fallback="The token could not be updated. Refresh the list and try again."
            />
          ) : null
        }
        filters={[
          {
            id: 'personal-token-search',
            label: 'Search tokens',
            type: 'text',
            value: search,
            placeholder: 'Token name or permission…',
            onValueChange: (value) => {
              onSearchChange({ q: value, page: 1 })
            },
            span: 'two',
          },
          {
            id: 'personal-token-state',
            label: 'State',
            type: 'select',
            value: stateFilter,
            options: [
              { value: 'all', label: 'Any state' },
              { value: 'active', label: 'Active' },
              { value: 'disabled', label: 'Disabled' },
              { value: 'provisioning', label: 'Pending setup' },
              { value: 'revoking', label: 'Revoking' },
            ],
            onValueChange: (value) => {
              onSearchChange({ state: value as typeof stateFilter, page: 1 })
            },
          },
        ]}
        pagination={{
          pageSize,
          pageSizeId: 'personal-tokens-page-size',
          onPageSizeChange: (value) => {
            onSearchChange({ pageSize: value, page: 1 })
          },
          clearFiltersDisabled:
            !search && stateFilter === 'all' && currentPageIndex === 0,
          onClearFilters: () => {
            onSearchChange({ q: '', state: 'all', page: 1 })
          },
          summary: resultsPending
            ? 'Loading tokens…'
            : filteredTokens.length === 0
              ? 'No tokens'
              : `Showing ${currentPageIndex * pageSize + 1}–${Math.min((currentPageIndex + 1) * pageSize, filteredTokens.length)} of ${filteredTokens.length}`,
          pending: resultsPending,
          canPrevious: table.getCanPreviousPage(),
          canNext: table.getCanNextPage(),
          onPrevious: () => table.previousPage(),
          onNext: () => table.nextPage(),
        }}
      >
        {resultsPending ? (
          <div role="status" className="page-message">
            Loading tokens…
          </div>
        ) : tokens.isError ? (
          <div className="page-message grid justify-items-start gap-2">
            <span>Tokens could not be loaded.</span>
            <Button variant="outline" onClick={() => void tokens.refetch()}>
              Refresh tokens
            </Button>
          </div>
        ) : table.getRowModel().rows.length === 0 ? (
          <div className="page-message">
            {tokens.data?.length
              ? 'No tokens match the current filters.'
              : 'No personal token issued.'}
          </div>
        ) : (
          <DataTable table={table} scrollParent sticky />
        )}
      </DataPageShell>
      {editToken ? (
        <TokenGrantsSheet
          key={editToken.id}
          token={editToken}
          userId={userId}
          environments={environments.data?.items ?? []}
          onClose={() => setEditToken(null)}
        />
      ) : null}
      <ConfirmDialog
        open={deleteTarget !== null}
        title={`Delete ${deleteTarget?.name ?? 'personal token'}?`}
        content="This permanently removes the token and its client credentials."
        confirmLabel="Delete token"
        pending={deleteToken.isPending}
        error={
          deleteToken.isError
            ? 'Deletion could not be confirmed. Try again; the token remains visible.'
            : undefined
        }
        onOpenChange={(open) => {
          if (!open && !deleteToken.isPending) {
            setDeleteTarget(null)
            deleteToken.reset()
          }
        }}
        onConfirm={async () => {
          if (!deleteTarget) return
          await deleteToken.mutateAsync({ tokenId: deleteTarget.id })
          setDeleteTarget(null)
          deleteToken.reset()
        }}
      />
    </PageViewport>
  )
}
