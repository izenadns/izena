import { useBoundedPageIndex } from '@/hooks/use-bounded-page-index'
import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
import { distinguishById } from '@/components/forms/disambiguate-option-labels'
import { PrincipalName } from '@/components/data-display/principal-name'
import { SegmentedTabs } from '@/components/navigation/segmented-tabs'
import { StatusMark } from '@/components/feedback/status-mark'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  DataTable,
  type DataTableColumnMeta,
} from '@/components/collections/data-table'
import { TableActions } from '@/components/ui/table'
import { LoadingState } from '@/components/feedback/loading-state'
import { accessError } from '@/features/access/mutation-error'
import { SessionVerificationDialog } from '@/features/auth/components/session-verification-dialog'
import { useAuthSession, useSystemAccess } from '@/features/auth/queries'
import { GroupFormSheet } from '@/features/identities/components/group-form-sheet'
import { ServiceAccountFormSheet } from '@/features/identities/components/service-account-form-sheet'
import { ServiceAccountTokensSheet } from '@/features/identities/components/service-account-tokens-sheet'
import type { IdentitySearch } from '@/features/identities/identity-search'
import type { User } from '@/features/users/api'
import { UserActions } from '@/features/users/components/user-actions'
import {
  UserFormSheet,
  type UserForm,
} from '@/features/users/components/user-form-sheet'
import { IdentityStatusMark } from '@/features/identities/components/identity-status-mark'
import {
  useDeleteUser,
  useDisableUser,
  useEnableUser,
  useUsers,
} from '@/features/users/queries'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { useOneTimeSecretGuard } from '@/contexts/one-time-secret-guard/use-one-time-secret-guard'
import { ApiError, isReadDenied } from '@/lib/api/errors'
import {
  directorySearchError,
  paginationSearch,
  tablePagination,
} from '@/lib/routing/table-search'
import {
  createColumnHelper,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  tableFeatures,
  useTable,
  type PaginationState,
  type Updater,
} from '@tanstack/react-table'
import { useCallback, useMemo, useState } from 'react'
import type { GlobalAdministrator, GlobalServiceAccount, Group } from '../api'
import {
  useDeleteGroup,
  useDeleteIdentityServiceAccount,
  useGlobalAdministrators,
  useGrantGlobalAdministrator,
  useGroups,
  useIdentityServiceAccounts,
  useRevokeGlobalAdministrator,
  useSetIdentityServiceAccountStatus,
} from '../queries'

const identityTableFeatures = tableFeatures({
  rowPaginationFeature,
  columnMeta: metaHelper<DataTableColumnMeta>(),
})

const userColumn = createColumnHelper<typeof identityTableFeatures, User>()

const groupColumn = createColumnHelper<typeof identityTableFeatures, Group>()

const accountColumn = createColumnHelper<
  typeof identityTableFeatures,
  GlobalServiceAccount
>()

function sourceLabel(source: User['identity_provider']) {
  return source === 'local' ? 'Local' : source.toUpperCase()
}

function principalKey(
  principalKind: GlobalAdministrator['principal_kind'],
  principalId: string,
) {
  return `${principalKind}:${principalId}`
}

function GlobalAdminCell({
  granted,
  label,
  onChange,
  loading = false,
  unavailable = false,
}: {
  granted: boolean
  label?: string | undefined
  onChange: (() => void) | undefined
  loading?: boolean
  unavailable?: boolean
}) {
  const known = !loading && !unavailable
  return (
    <TableActions>
      {!known ? (
        <StatusMark
          label={loading ? 'checking…' : 'unavailable'}
          tone="muted"
        />
      ) : (
        <StatusMark
          label={granted ? 'Direct grant' : 'No direct grant'}
          tone={granted ? 'success' : 'muted'}
        />
      )}
      {onChange && (
        <Button
          size="compact"
          variant={granted ? 'outline-destructive' : 'outline-primary'}
          onClick={onChange}
          aria-label={
            known && label
              ? `${granted ? 'Revoke' : 'Grant'} · ${label}`
              : undefined
          }
          disabled={!known}
        >
          {!known
            ? loading
              ? 'Checking…'
              : 'Unavailable'
            : granted
              ? 'Revoke'
              : 'Grant'}
        </Button>
      )}
    </TableActions>
  )
}

type UserConfirmation = Pick<User, 'id' | 'identity_provider'> & {
  label: string
}

type IdentitiesPageProps = {
  search: IdentitySearch
  onSearchChange: (patch: Partial<IdentitySearch>) => Promise<void>
}

export function IdentitiesPage(props: IdentitiesPageProps) {
  const guard = useOneTimeSecretGuard()
  const held = guard.phase !== 'idle'
  const { available, capability, denied, isSystemAdmin } = useSystemAccess({
    enabled: !guard.notice,
  })
  const [tokensFor, setTokensFor] = useState<GlobalServiceAccount | null>(null)
  const { pageSize, pageIndex } = tablePagination(props.search)
  const search = useDebouncedValue(props.search.q.trim(), 300)
  const accounts = useIdentityServiceAccounts(
    { search, limit: pageSize, offset: pageIndex * pageSize },
    isSystemAdmin && !directorySearchError(search),
  )
  const selected =
    tokensFor && accounts.data?.items.find(({ id }) => id === tokensFor.id)
  if (denied && !held) {
    if (tokensFor) setTokensFor(null)
    return (
      <ForbiddenState
        title="Identity administration is restricted"
        description="Global administrator access is required to manage identities."
        retry={() => void capability.refetch()}
      />
    )
  }

  // The issuing sheet must outlive the directory when access is withdrawn.
  return (
    <>
      {held && !isSystemAdmin ? null : capability.data ? (
        <IdentityDirectory
          {...props}
          accounts={accounts}
          debouncedSearch={search}
          onManageTokens={setTokensFor}
        />
      ) : (
        <LoadingState title="Checking administrator access…" />
      )}
      {tokensFor && (
        <ServiceAccountTokensSheet
          account={selected ?? tokensFor}
          canManage={isSystemAdmin && accounts.isSuccess && Boolean(selected)}
          onClose={() => setTokensFor(null)}
        />
      )}
      {available && capability.isError && !held && (
        <SessionVerificationDialog
          checkingAccess
          pending={capability.isFetching}
          onRetry={() => void capability.refetch()}
        />
      )}
    </>
  )
}

function IdentityDirectory({
  search: view,
  onSearchChange,
  onManageTokens,
  accounts,
  debouncedSearch,
}: IdentitiesPageProps & {
  accounts: ReturnType<typeof useIdentityServiceAccounts>
  debouncedSearch: string
  onManageTokens: (account: GlobalServiceAccount) => void
}) {
  const tab = view.tab
  const search = view.q
  const pagination = tablePagination(view)
  const { pageSize } = pagination
  const offset = pagination.pageIndex * pageSize
  const status = view.status
  const session = useAuthSession()
  const currentUserId = session.data?.user_id
  const list = { search: debouncedSearch, limit: pageSize, offset }
  const searchError = directorySearchError(debouncedSearch)
  const users = useUsers(
    { ...list, ...(status === 'all' ? {} : { status }) },
    !searchError,
  )
  const groups = useGroups(list, !searchError)
  const directoryProviders = groups.data?.directory_providers
  const active = tab === 'users' ? users : tab === 'groups' ? groups : accounts
  const [userForm, setUserForm] = useState<UserForm | null>(null)
  const [disableUser, setDisableUser] = useState<UserConfirmation | null>(null)
  const [deleteUser, setDeleteUser] = useState<UserConfirmation | null>(null)
  const [groupForm, setGroupForm] = useState<Group | 'create' | null>(null)
  const [accountForm, setAccountForm] = useState<
    GlobalServiceAccount | 'create' | null
  >(null)
  const [deleteGroup, setDeleteGroup] = useState<Group | null>(null)
  const [deleteAccount, setDeleteAccount] =
    useState<GlobalServiceAccount | null>(null)
  const [disableAccount, setDisableAccount] =
    useState<GlobalServiceAccount | null>(null)
  const disable = useDisableUser()
  const enable = useEnableUser()
  const removeUser = useDeleteUser()
  const removeGroup = useDeleteGroup()
  const removeAccount = useDeleteIdentityServiceAccount()
  const setAccountStatus = useSetIdentityServiceAccountStatus()
  const administrators = useGlobalAdministrators()
  const grantAdministrator = useGrantGlobalAdministrator()
  const revokeAdministrator = useRevokeGlobalAdministrator()
  const { reset: resetGrantAdministrator } = grantAdministrator
  const { reset: resetRevokeAdministrator } = revokeAdministrator
  const { reset: resetDisableUser } = disable
  const { reset: resetEnableUser, mutateAsync: enableUser } = enable
  const { reset: resetRemoveUser } = removeUser
  const { reset: resetRemoveGroup } = removeGroup
  const { reset: resetRemoveAccount } = removeAccount
  const { reset: resetAccountStatus, mutateAsync: changeAccountStatus } =
    setAccountStatus
  const [globalAdminAction, setGlobalAdminAction] = useState<{
    kind: 'grant' | 'revoke'
    principalKind: GlobalAdministrator['principal_kind']
    principalId: string
    principalName: string
  } | null>(null)
  const globalAdminMutation =
    globalAdminAction?.kind === 'grant'
      ? grantAdministrator
      : revokeAdministrator
  const adminError = accessError(globalAdminMutation.error, 'Request failed')

  const total = active.data?.total ?? 0
  const items = active.data?.items ?? []
  const globalAdministratorIDs = useMemo(
    () =>
      new Set(
        (administrators.data ?? []).map((administrator) =>
          principalKey(
            administrator.principal_kind,
            administrator.principal_id,
          ),
        ),
      ),
    [administrators.data],
  )
  const title =
    tab === 'users'
      ? 'Add user'
      : tab === 'groups'
        ? 'Create group'
        : 'Create service account'
  const userLabel = useMemo(
    () =>
      distinguishById(
        (users.data?.items ?? []).map((user) => user.display_name),
      ),
    [users.data],
  )
  const checkingAdministrators =
    administrators.isPending || administrators.isFetching || active.isFetching
  const adminUnavailable = administrators.isError || active.isError
  const renderAdminCell = useCallback(
    (
      principalKind: GlobalAdministrator['principal_kind'],
      principalId: string,
      principalName: string,
      canGrant: boolean,
      label?: string,
    ) => {
      const granted = globalAdministratorIDs.has(
        principalKey(principalKind, principalId),
      )
      const canRevoke =
        principalKind !== 'user' || principalId !== currentUserId
      const canChange = granted ? canRevoke : canGrant
      const change = () => {
        resetGrantAdministrator()
        resetRevokeAdministrator()
        setGlobalAdminAction({
          kind: granted ? 'revoke' : 'grant',
          principalKind,
          principalId,
          principalName,
        })
      }
      return (
        <GlobalAdminCell
          granted={granted}
          label={label}
          loading={checkingAdministrators}
          unavailable={adminUnavailable}
          onChange={canChange ? change : undefined}
        />
      )
    },
    [
      currentUserId,
      globalAdministratorIDs,
      checkingAdministrators,
      adminUnavailable,
      resetGrantAdministrator,
      resetRevokeAdministrator,
      setGlobalAdminAction,
    ],
  )
  const userColumns = useMemo(
    () =>
      userColumn.columns([
        userColumn.accessor('display_name', {
          header: 'User',
          cell: ({ row }) => {
            const user = row.original

            return (
              <PrincipalName kind="user" detail={user.email}>
                {userLabel(user.display_name, user.id)}
              </PrincipalName>
            )
          },
        }),
        userColumn.accessor('identity_provider', {
          header: 'Source',
          cell: ({ row }) => sourceLabel(row.original.identity_provider),
          meta: { cell: { variant: 'muted' } },
        }),
        userColumn.accessor('status', {
          header: 'State',
          cell: ({ row }) => {
            const user = row.original

            return (
              <IdentityStatusMark
                status={user.status}
                mustChangePassword={user.must_change_password}
              />
            )
          },
        }),
        userColumn.display({
          id: 'global_admin',
          header: 'Global admin',
          cell: ({ row: { original: user } }) => {
            const label = userLabel(user.display_name, user.id)
            return renderAdminCell(
              'user',
              user.id,
              label,
              user.status === 'active',
              label === user.display_name ? undefined : label,
            )
          },
        }),
        userColumn.display({
          id: 'actions',
          cell: ({ row }) => {
            const user = row.original
            const target = {
              id: user.id,
              identity_provider: user.identity_provider,
              label: userLabel(user.display_name, user.id),
            }

            return (
              <UserActions
                user={user}
                disablePending={disable.isPending}
                enablePending={enable.isPending}
                deletePending={removeUser.isPending}
                onDelete={
                  user.id === currentUserId
                    ? undefined
                    : () => {
                        resetRemoveUser()
                        setDeleteUser(target)
                      }
                }
                onEdit={() => setUserForm({ mode: 'edit', user })}
                onResetPassword={
                  user.id === currentUserId
                    ? undefined
                    : () => setUserForm({ mode: 'reset', user })
                }
                onEnable={() => {
                  resetEnableUser()
                  void enableUser(user.id).catch(() => undefined)
                }}
                onDisable={
                  user.id === currentUserId
                    ? undefined
                    : () => {
                        resetDisableUser()
                        setDisableUser(target)
                      }
                }
              />
            )
          },
          meta: {
            head: { align: 'right', column: 'actions' },
            cell: { align: 'right' },
          },
        }),
      ]),
    [
      currentUserId,
      renderAdminCell,
      userLabel,
      disable.isPending,
      enable.isPending,
      removeUser.isPending,
      resetRemoveUser,
      resetEnableUser,
      enableUser,
      resetDisableUser,
      setUserForm,
      setDisableUser,
      setDeleteUser,
    ],
  )
  const groupColumns = useMemo(
    () =>
      groupColumn.columns([
        groupColumn.accessor('name', {
          header: 'Group',
          cell: ({ row }) => {
            const group = row.original

            return (
              <PrincipalName
                kind="group"
                description={group.description || 'No description'}
              >
                {group.name}
              </PrincipalName>
            )
          },
        }),
        groupColumn.display({
          id: 'source',
          header: 'Source',
          cell: ({ row }) =>
            sourceLabel(row.original.directory_source?.provider ?? 'local'),
          meta: { cell: { variant: 'muted' } },
        }),
        groupColumn.display({
          id: 'members',
          header: 'Members',
          cell: ({ row }) => row.original.member_ids.length,
          meta: { cell: { variant: 'muted' } },
        }),
        groupColumn.display({
          id: 'global_admin',
          header: 'Global admin',
          cell: ({ row: { original: group } }) =>
            renderAdminCell('group', group.id, group.name, true),
        }),
        groupColumn.display({
          id: 'actions',
          cell: ({ row }) => {
            const group = row.original

            return (
              <TableActions>
                <Button
                  size="compact"
                  variant="outline"
                  onClick={() => setGroupForm(group)}
                >
                  Edit
                </Button>
                <Button
                  size="compact"
                  variant="destructive"
                  onClick={() => {
                    resetRemoveGroup()
                    setDeleteGroup(group)
                  }}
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
    [renderAdminCell, resetRemoveGroup, setGroupForm, setDeleteGroup],
  )
  const accountColumns = useMemo(
    () =>
      accountColumn.columns([
        accountColumn.accessor('name', {
          header: 'Service account',
          cell: ({ row }) => {
            const account = row.original

            return (
              <PrincipalName
                kind="service_account"
                description={account.description || 'No description'}
              >
                {account.name}
              </PrincipalName>
            )
          },
        }),
        accountColumn.accessor('status', {
          header: 'State',
          cell: ({ row }) => (
            <IdentityStatusMark status={row.original.status} />
          ),
        }),
        accountColumn.display({
          id: 'global_admin',
          header: 'Global admin',
          cell: ({ row: { original: account } }) =>
            renderAdminCell(
              'service_account',
              account.id,
              account.name,
              account.status === 'active',
            ),
        }),
        accountColumn.display({
          id: 'actions',
          cell: ({ row }) => {
            const account = row.original

            return (
              <TableActions>
                {account.status !== 'deleting' && (
                  <Button
                    size="compact"
                    variant="outline"
                    onClick={() => setAccountForm(account)}
                  >
                    Edit
                  </Button>
                )}
                <Button
                  size="compact"
                  variant="outline"
                  onClick={() => onManageTokens(account)}
                >
                  Tokens
                </Button>
                {account.status !== 'deleting' && (
                  <Button
                    size="compact"
                    variant={
                      account.status === 'active' ? 'destructive' : 'outline'
                    }
                    disabled={setAccountStatus.isPending}
                    onClick={() => {
                      resetAccountStatus()
                      if (account.status === 'active') {
                        setDisableAccount(account)
                        return
                      }
                      void changeAccountStatus({
                        id: account.id,
                        enabled: true,
                      }).catch(() => undefined)
                    }}
                  >
                    {account.status === 'active' ? 'Disable' : 'Enable'}
                  </Button>
                )}
                <Button
                  size="compact"
                  variant="destructive"
                  onClick={() => {
                    resetRemoveAccount()
                    setDeleteAccount(account)
                  }}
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
      renderAdminCell,
      setAccountStatus.isPending,
      resetAccountStatus,
      changeAccountStatus,
      resetRemoveAccount,
      setAccountForm,
      setDisableAccount,
      setDeleteAccount,
      onManageTokens,
    ],
  )
  const tableOptions = {
    features: identityTableFeatures,
    getRowId: ({ id }: { id: string }) => id,
    manualPagination: true,
    state: { pagination },
    onPaginationChange: (updater: Updater<PaginationState>) => {
      const next = functionalUpdate(updater, pagination)
      void onSearchChange(paginationSearch(next))
    },
  }
  const userTable = useTable({
    ...tableOptions,
    columns: userColumns,
    data: users.data?.items ?? [],
    rowCount: users.data?.total ?? 0,
  })
  const groupTable = useTable({
    ...tableOptions,
    columns: groupColumns,
    data: groups.data?.items ?? [],
    rowCount: groups.data?.total ?? 0,
  })
  const accountTable = useTable({
    ...tableOptions,
    columns: accountColumns,
    data: accounts.data?.items ?? [],
    rowCount: accounts.data?.total ?? 0,
  })
  const activeTable =
    tab === 'users' ? userTable : tab === 'groups' ? groupTable : accountTable
  useBoundedPageIndex(
    pagination.pageIndex,
    activeTable.getPageCount(),
    active.isSuccess,
    onSearchChange,
  )

  const renderDirectory = () => {
    if (active.isError) {
      const error = active.error
      if (error instanceof ApiError && error.status === 403)
        return (
          <ForbiddenState
            title="Identity administration is restricted"
            description="Global administrator access is required to manage identities."
            retry={() => void active.refetch()}
          />
        )
      return (
        <ErrorState
          title="Identities could not be loaded"
          description={
            error instanceof Error
              ? error.message
              : 'The identity directory is unavailable.'
          }
          retry={() => void active.refetch()}
        />
      )
    }
    const loadingDirectory = active.isPending && !searchError

    return (
      <PageViewport>
        <DataPageShell
          title="Identities"
          notices={
            enable.error || (setAccountStatus.error && !disableAccount) ? (
              <Alert variant="error">
                <AlertTitle>Identity status could not be changed</AlertTitle>
                <AlertDescription>
                  {(enable.error ?? setAccountStatus.error)?.message ??
                    'Refresh the identity directory before retrying.'}
                </AlertDescription>
              </Alert>
            ) : undefined
          }
          actions={
            loadingDirectory ? undefined : (
              <Button
                onClick={() => {
                  if (tab === 'users') setUserForm({ mode: 'create' })
                  else if (tab === 'groups') setGroupForm('create')
                  else setAccountForm('create')
                }}
              >
                {title}
              </Button>
            )
          }
          summary={
            <div className="border-border px-page-gutter flex items-center border-b py-3">
              <SegmentedTabs
                id="identity-types"
                ariaLabel="Identity types"
                options={[
                  {
                    id: 'users',
                    label: 'Users',
                    ...(users.data ? { count: users.data.total } : {}),
                  },
                  {
                    id: 'groups',
                    label: 'Groups',
                    ...(groups.data ? { count: groups.data.total } : {}),
                  },
                  {
                    id: 'service-accounts',
                    label: 'Service accounts',
                    ...(accounts.data ? { count: accounts.data.total } : {}),
                  },
                ]}
                value={tab}
                onChange={(value) => {
                  void onSearchChange({ tab: value, page: 1 })
                }}
              />
            </div>
          }
          filters={[
            {
              id: 'identity-search',
              invalid: Boolean(searchError),
              label: 'Search',
              type: 'text',
              value: search,
              placeholder: 'Name, email, description…',
              onValueChange: (value) => onSearchChange({ q: value, page: 1 }),
              span: 'two',
            },
            ...(tab === 'users'
              ? [
                  {
                    id: 'identity-status',
                    label: 'Status',
                    type: 'select' as const,
                    value: status,
                    options: [
                      { value: 'all', label: 'Any status' },
                      { value: 'active', label: 'Active' },
                      { value: 'disabled', label: 'Disabled' },
                      { value: 'deleting', label: 'Deleting' },
                    ],
                    onValueChange: (value: string) => {
                      void onSearchChange({
                        status: value as typeof status,
                        page: 1,
                      })
                    },
                  },
                ]
              : []),
          ]}
          pagination={{
            pending: loadingDirectory,
            summary: loadingDirectory
              ? 'Loading…'
              : items.length === 0
                ? `No ${tab === 'service-accounts' ? 'service accounts' : tab}`
                : `Showing ${offset + 1}–${Math.min(offset + items.length, total)} of ${total}`,
            pageSize,
            pageSizeId: 'identities-page-size',
            onPageSizeChange: (value) => {
              void onSearchChange({ pageSize: value, page: 1 })
            },
            clearFiltersDisabled: !search && status === 'all' && offset === 0,
            onClearFilters: () => {
              void onSearchChange({ q: '', status: 'all', page: 1 })
            },
            canPrevious: activeTable.getCanPreviousPage(),
            canNext: activeTable.getCanNextPage(),
            onPrevious: () => activeTable.previousPage(),
            onNext: () => activeTable.nextPage(),
          }}
        >
          <div
            id="identity-types-panel"
            role="tabpanel"
            aria-labelledby={`identity-types-${tab}-tab`}
            tabIndex={0}
          >
            {searchError ? (
              <p role="alert" className="page-message">
                {searchError}
              </p>
            ) : loadingDirectory ? (
              <div role="status" className="page-message">
                Loading identities…
              </div>
            ) : items.length === 0 ? (
              <div className="page-message">
                No{' '}
                {tab === 'service-accounts'
                  ? 'service account'
                  : tab.slice(0, -1)}{' '}
                matches the current filters.
              </div>
            ) : tab === 'users' ? (
              <DataTable table={userTable} scrollParent sticky />
            ) : tab === 'groups' ? (
              <DataTable table={groupTable} scrollParent sticky />
            ) : (
              <DataTable table={accountTable} scrollParent sticky />
            )}
          </div>
        </DataPageShell>
      </PageViewport>
    )
  }
  const directory = renderDirectory()
  let adminTargetChanged = false
  if (globalAdminAction) {
    const { principalKind, principalId, kind } = globalAdminAction
    const target = items.find(({ id }) => id === principalId)
    const granted = globalAdministratorIDs.has(
      principalKey(principalKind, principalId),
    )
    adminTargetChanged =
      (administrators.isSuccess && granted !== (kind === 'revoke')) ||
      (active.isSuccess &&
        (!target ||
          (kind === 'grant' &&
            'status' in target &&
            target.status !== 'active')))
    if (
      isReadDenied(active.error) ||
      isReadDenied(administrators.error) ||
      (adminTargetChanged && globalAdminMutation.isIdle)
    ) {
      setGlobalAdminAction(null)
    }
  }
  if (isReadDenied(active.error)) return directory

  return (
    <>
      {directory}
      {globalAdminAction ? (
        <ConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open && !globalAdminMutation.isPending)
              setGlobalAdminAction(null)
          }}
          title={
            globalAdminAction.kind === 'grant'
              ? `Grant global administration to ${globalAdminAction.principalName}?`
              : `Revoke global administration from ${globalAdminAction.principalName}?`
          }
          content={
            globalAdminAction.kind === 'grant'
              ? `This gives ${globalAdminAction.principalName} organization-wide administration, including environment and identity management.`
              : `This removes the direct administrator grant from ${globalAdminAction.principalName}. Group memberships and other grants remain in effect.`
          }
          confirmLabel={
            globalAdminAction.kind === 'grant'
              ? 'Grant administrator'
              : 'Revoke administrator'
          }
          pending={globalAdminMutation.isPending}
          confirmDisabled={
            checkingAdministrators || adminUnavailable || adminTargetChanged
          }
          errorTitle={adminError.title}
          error={
            globalAdminMutation.isError
              ? (adminError.error?.message ?? adminError.fallback)
              : adminUnavailable
                ? 'Close this dialog and refresh the directory before trying again.'
                : null
          }
          onConfirm={async () => {
            await globalAdminMutation.mutateAsync({
              principalKind: globalAdminAction.principalKind,
              principalId: globalAdminAction.principalId,
            })
            setGlobalAdminAction((active) =>
              active === globalAdminAction ? null : active,
            )
          }}
        />
      ) : null}
      {userForm && session.data ? (
        <UserFormSheet
          session={session.data}
          {...userForm}
          onClose={() => setUserForm(null)}
        />
      ) : null}
      {groupForm ? (
        <GroupFormSheet
          group={groupForm === 'create' ? undefined : groupForm}
          directoryProviders={directoryProviders}
          onClose={() => setGroupForm(null)}
        />
      ) : null}
      {accountForm ? (
        <ServiceAccountFormSheet
          account={accountForm === 'create' ? undefined : accountForm}
          onClose={() => setAccountForm(null)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(disableUser)}
        onOpenChange={(open) => {
          if (!open && !disable.isPending) setDisableUser(null)
        }}
        title={`Disable ${disableUser?.label ?? 'user'}?`}
        content="This stops sign-in and disables personal tokens. Grants and group memberships are retained."
        confirmLabel="Disable user"
        pending={disable.isPending}
        error={disable.error?.message}
        onConfirm={async () => {
          if (!disableUser) return
          await disable.mutateAsync(disableUser.id)
          setDisableUser(null)
        }}
      />
      <ConfirmDialog
        open={deleteUser !== null}
        onOpenChange={(open) => {
          if (!open && !removeUser.isPending) setDeleteUser(null)
        }}
        title={`Delete ${deleteUser?.label ?? 'user'}?`}
        content={
          deleteUser?.identity_provider === 'local'
            ? 'Permanently delete this user, access grants and credentials. Audit history is retained.'
            : 'Delete this user, access grants and credentials. Audit history is retained. The external account can sign in again as a new user.'
        }
        confirmLabel="Delete user"
        pending={removeUser.isPending}
        error={removeUser.error?.message}
        onConfirm={async () => {
          if (!deleteUser) return
          await removeUser.mutateAsync({ userId: deleteUser.id })
          setDeleteUser(null)
        }}
      />
      <ConfirmDialog
        open={disableAccount !== null}
        onOpenChange={(open) => {
          if (!open && !setAccountStatus.isPending) {
            setAccountStatus.reset()
            setDisableAccount(null)
          }
        }}
        title={`Disable ${disableAccount?.name ?? 'account'}?`}
        content="This stops the service account's API access. Review dependent automation before continuing."
        confirmLabel="Disable account"
        pending={setAccountStatus.isPending}
        error={
          setAccountStatus.isError
            ? setAccountStatus.error instanceof ApiError
              ? setAccountStatus.error.message
              : 'The account status could not be confirmed. Refresh before retrying.'
            : undefined
        }
        onConfirm={async () => {
          if (!disableAccount) return
          await setAccountStatus.mutateAsync({
            id: disableAccount.id,
            enabled: false,
          })
          setDisableAccount(null)
          setAccountStatus.reset()
        }}
      />
      <ConfirmDialog
        open={Boolean(deleteGroup)}
        onOpenChange={(open) => {
          if (!open) setDeleteGroup(null)
        }}
        title={`Delete ${deleteGroup?.name ?? 'group'}?`}
        content="This deletes the group and all its access grants. Member accounts will remain."
        confirmLabel="Delete group"
        pending={removeGroup.isPending}
        error={removeGroup.error?.message}
        onConfirm={async () => {
          if (!deleteGroup) return
          await removeGroup.mutateAsync({ groupId: deleteGroup.id })
          setDeleteGroup(null)
        }}
      />
      <ConfirmDialog
        open={Boolean(deleteAccount)}
        onOpenChange={(open) => {
          if (!open) setDeleteAccount(null)
        }}
        title={`Delete ${deleteAccount?.name ?? 'service account'}?`}
        content="This deletes the service account, its tokens and all its access grants."
        confirmLabel="Delete service account"
        pending={removeAccount.isPending}
        error={removeAccount.error?.message}
        onConfirm={async () => {
          if (!deleteAccount) return
          await removeAccount.mutateAsync({
            serviceAccountId: deleteAccount.id,
          })
          setDeleteAccount(null)
        }}
      />
    </>
  )
}
