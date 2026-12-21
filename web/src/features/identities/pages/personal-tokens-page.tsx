import { formatDateTime } from '@/lib/format/date'
import { MutationErrorAlert } from '@/components/feedback/mutation-error-alert'
import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import {
  canChangeToken,
  TokenStatusMark,
  tokenStatusMarks,
} from '@/features/identities/components/token-status-mark'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import { TableActions } from '@/components/ui/table'
import { useOneTimeSecretGuard } from '@/contexts/one-time-secret-guard/use-one-time-secret-guard'
import { useAuthSession } from '@/features/auth/queries'
import { useReadDenied } from '@/hooks/use-read-denied'
import { environmentChoices } from '@/features/environments/context'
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
import { tablePagination } from '@/lib/routing/table-search'
import { useTokenDNSNames } from '../hooks/use-token-dns-names'
import { useQuery } from '@tanstack/react-query'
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

const tokenStateOptions = [
  { value: 'all', label: 'Any state' },
  ...Object.entries(tokenStatusMarks).map(([value, { label }]) => ({
    value,
    label,
  })),
]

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
  onSearchChange: (patch: Partial<TokenSearch>) => Promise<void>
}) {
  const session = useAuthSession()
  const { notice } = useOneTimeSecretGuard()
  const userId = notice ? '' : (session.data?.user_id ?? '')
  const environments = useQuery({
    ...environmentCatalogQueryOptions(),
    select: environmentChoices,
    enabled: Boolean(userId),
  })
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
  const {
    serverNames,
    zoneNames,
    isPending: namesPending,
  } = useTokenDNSNames(grantsForNameReads)
  const searchPending =
    Boolean(searchTerm) &&
    ((environments.isPending &&
      tokensByState.some((token) => token.grants.length > 0)) ||
      namesPending)
  const resultsPending = tokens.isPending || (tokens.isSuccess && searchPending)
  const filteredTokens = tokensByState.filter(
    (token) =>
      !searchTerm ||
      token.name.toLowerCase().includes(searchTerm) ||
      token.status.includes(searchTerm) ||
      tokenStatusMarks[token.status].label.toLowerCase().includes(searchTerm) ||
      personalTokenGrantSummary(
        token,
        environments.data?.items ?? [],
        serverNames,
        zoneNames,
      )
        .toLowerCase()
        .includes(searchTerm),
  )
  const setStatus = useSetPersonalTokenStatus(userId)
  const { mutate: changeTokenStatus } = setStatus
  const deleteToken = useDeletePersonalToken(userId)
  const pending = setStatus.isPending || deleteToken.isPending
  const changesDisabled =
    pending || !tokens.isSuccess || tokens.fetchStatus !== 'idle'
  const [issueOpen, setIssueOpen] = useState(false)
  const [editTokenId, setEditTokenId] = useState<string | null>(null)
  const denied = useReadDenied(tokens)
  const editToken =
    editTokenId && !denied
      ? tokens.data?.find(
          (token) => token.id === editTokenId && canChangeToken(token.status),
        )
      : undefined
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

            return (
              <span className="block min-w-28 font-semibold [overflow-wrap:anywhere]">
                {token.name}
              </span>
            )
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
        tokenColumn.accessor('created_at', {
          header: 'Created',
          cell: ({ row }) => (
            <time dateTime={row.original.created_at}>
              {formatDateTime(row.original.created_at)}
            </time>
          ),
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
                      disabled={changesDisabled}
                      onClick={() => setEditTokenId(token.id)}
                    >
                      Edit
                    </Button>
                    <Button
                      size="compact"
                      variant="outline"
                      disabled={changesDisabled}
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
                  disabled={changesDisabled}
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
      changesDisabled,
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
      void onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
    autoResetPageIndex: false,
  })
  const currentPageIndex = Math.min(
    pageIndex,
    Math.max(0, table.getPageCount() - 1),
  )
  useEffect(() => {
    if (tokens.isSuccess && !searchPending && currentPageIndex !== pageIndex)
      void onSearchChange({ page: currentPageIndex + 1 })
  }, [
    tokens.isSuccess,
    searchPending,
    currentPageIndex,
    pageIndex,
    onSearchChange,
  ])

  // Keep the issuing sheet mounted until the original document releases it.
  const issuer = (
    <PersonalTokenIssueSheet
      userId={userId}
      tokens={tokens}
      environments={environments}
      open={issueOpen}
      onClose={() => setIssueOpen(false)}
      mutationPending={pending}
    />
  )
  if (notice) return <PageViewport>{issuer}</PageViewport>

  return (
    <PageViewport>
      {issuer}
      <DataPageShell
        title="Personal tokens"
        actions={
          <Button onClick={() => setIssueOpen(true)} disabled={changesDisabled}>
            Issue personal token
          </Button>
        }
        notices={
          setStatus.isError ? (
            <MutationErrorAlert
              failed={setStatus.isError}
              error={setStatus.error}
              title="Token update failed"
              fallback="The token could not be updated. Check its status before retrying."
            />
          ) : null
        }
        filters={[
          {
            id: 'personal-token-search',
            label: 'Search tokens',
            type: 'text',
            value: search,
            placeholder: 'Token name, state or permission…',
            onValueChange: (value) => onSearchChange({ q: value, page: 1 }),
            span: 'two',
          },
          {
            id: 'personal-token-state',
            label: 'State',
            type: 'select',
            value: stateFilter,
            options: tokenStateOptions,
            onValueChange: (value) => {
              void onSearchChange({
                state: value as typeof stateFilter,
                page: 1,
              })
            },
          },
        ]}
        pagination={{
          pageSize,
          pageSizeId: 'personal-tokens-page-size',
          onPageSizeChange: (value) => {
            void onSearchChange({ pageSize: value, page: 1 })
          },
          clearFiltersDisabled:
            !search && stateFilter === 'all' && currentPageIndex === 0,
          onClearFilters: () => {
            void onSearchChange({ q: '', state: 'all', page: 1 })
          },
          summary: tokens.isError
            ? null
            : resultsPending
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
              : 'No personal tokens issued.'}
          </div>
        ) : (
          <DataTable table={table} scrollParent sticky />
        )}
      </DataPageShell>
      {editToken ? (
        <TokenGrantsSheet
          key={editToken.id}
          token={editToken}
          tokens={tokens}
          userId={userId}
          environments={environments.data?.items ?? []}
          onClose={() => setEditTokenId(null)}
        />
      ) : null}
      <ConfirmDialog
        open={tokens.isSuccess && deleteTarget !== null}
        confirmDisabled={changesDisabled}
        title={`Delete ${deleteTarget?.name ?? 'personal token'}?`}
        content="This permanently removes the token and its client credentials."
        confirmLabel="Delete token"
        pending={deleteToken.isPending}
        error={
          deleteToken.isError
            ? 'Deletion could not be confirmed. Check the token status before retrying.'
            : undefined
        }
        onOpenChange={(open) => {
          if (!open && !deleteToken.isPending) {
            setDeleteTarget(null)
            deleteToken.reset()
          }
        }}
        onConfirm={async () => {
          if (changesDisabled || !deleteTarget) return
          await deleteToken.mutateAsync({ tokenId: deleteTarget.id })
          setDeleteTarget(null)
          deleteToken.reset()
        }}
      />
    </PageViewport>
  )
}
