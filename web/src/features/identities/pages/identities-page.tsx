import { ConfirmDialog } from '@/components/feedback/confirm-dialog'
import { ErrorState } from '@/components/feedback/error-state'
import { ForbiddenState } from '@/components/feedback/forbidden-state'
import { DataPageShell } from '@/components/layout/data-page-shell'
import { PageViewport } from '@/components/layout/page-viewport'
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
import { useAuthSession } from '@/features/auth/queries'
import { GroupFormSheet } from '@/features/identities/components/group-form-sheet'
import { ServiceAccountFormSheet } from '@/features/identities/components/service-account-form-sheet'
import { ServiceAccountTokensSheet } from '@/features/identities/components/service-account-tokens-sheet'
import type { IdentitySearch } from '@/features/identities/identity-search'
import type { User } from '@/features/users/api'
import { UserActions } from '@/features/users/components/user-actions'
import { UserFormSheet } from '@/features/users/components/user-form-sheet'
import { IdentityStatusMark } from '@/features/identities/components/identity-status-mark'
import {
  useDeleteUser,
  useDisableUser,
  useEnableUser,
  useUsers,
} from '@/features/users/queries'
import { useDebouncedValue } from '@/hooks/use-debounced-value'
import { useOneTimeSecretGuard } from '@/contexts/one-time-secret-guard/use-one-time-secret-guard'
import { ApiError } from '@/lib/api/errors'
import { tablePagination } from '@/lib/routing/table-search'
import {
  createColumnHelper,
  functionalUpdate,
  metaHelper,
  rowPaginationFeature,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { useCallback, useEffect, useMemo, useState } from 'react'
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
  onGrant,
  onRevoke,
  loading = false,
  unavailable = false,
}: {
  granted: boolean
  onGrant?: (() => void) | undefined
  onRevoke?: (() => void) | undefined
  loading?: boolean
  unavailable?: boolean
}) {
  const known = !loading && !unavailable
  const change = granted ? onRevoke : onGrant
  return (
    <TableActions>
      {!known ? (
        <StatusMark
          label={loading ? 'checking…' : 'unavailable'}
          tone="muted"
        />
      ) : (
        <StatusMark
          label={granted ? 'Global admin' : 'Not global admin'}
          tone={granted ? 'success' : 'muted'}
        />
      )}
      {change && (
        <Button
          size="compact"
          variant={granted ? 'outline-destructive' : 'outline-primary'}
          onClick={change}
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

export function IdentitiesPage({
  search: view,
  onSearchChange,
}: {
  search: IdentitySearch
  onSearchChange: (patch: Partial<IdentitySearch>) => void
}) {
  const secretGuard = useOneTimeSecretGuard()
  const tab = view.tab
  const search = view.q
  const pagination = tablePagination(view)
  const { pageSize } = pagination
  const offset = pagination.pageIndex * pageSize
  const status = view.status
  const debouncedSearch = useDebouncedValue(search.trim(), 300)
  const session = useAuthSession()
  const currentUserId = session.data?.user_id
  const users = useUsers({
    search: debouncedSearch,
    ...(status === 'all' ? {} : { status }),
    limit: pageSize,
    offset,
  })
  const groups = useGroups({ search: debouncedSearch, limit: pageSize, offset })
  const directoryProviders = groups.data?.directory_providers
  const accounts = useIdentityServiceAccounts({
    search: debouncedSearch,
    limit: pageSize,
    offset,
  })
  const active = tab === 'users' ? users : tab === 'groups' ? groups : accounts
  const [userForm, setUserForm] = useState<'create' | 'edit' | 'reset' | null>(
    null,
  )
  const [selectedUser, setSelectedUser] = useState<User | undefined>()
  const [disableUser, setDisableUser] = useState<User | null>(null)
  const [deleteUser, setDeleteUser] = useState<User | null>(null)
  const [groupForm, setGroupForm] = useState<Group | 'create' | null>(null)
  const [accountForm, setAccountForm] = useState<
    GlobalServiceAccount | 'create' | null
  >(null)
  const [deleteGroup, setDeleteGroup] = useState<Group | null>(null)
  const [deleteAccount, setDeleteAccount] =
    useState<GlobalServiceAccount | null>(null)
  const [tokensFor, setTokensFor] = useState<GlobalServiceAccount | null>(null)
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
    target: Pick<
      GlobalAdministrator,
      'principal_kind' | 'principal_id' | 'principal_name'
    >
  } | null>(null)
  const globalAdminMutation =
    globalAdminAction?.kind === 'grant'
      ? grantAdministrator
      : revokeAdministrator

  const retainTokenWork =
    tokensFor !== null && (secretGuard.pending || secretGuard.visible)

  const total = active.data?.total ?? 0
  const items = active.data?.items ?? []
  const globalAdministratorIDs = useMemo(
    () =>
      new Set(
        (administrators.data ?? []).map(
          (administrator) =>
            `${administrator.principal_kind}:${administrator.principal_id}`,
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
  const requestGlobalAdminChange = useCallback(
    (
      action: 'grant' | 'revoke',
      principalKind: GlobalAdministrator['principal_kind'],
      principalId: string,
      principalName: string,
    ) => {
      resetGrantAdministrator()
      resetRevokeAdministrator()
      setGlobalAdminAction({
        kind: action,
        target: {
          principal_kind: principalKind,
          principal_id: principalId,
          principal_name: principalName,
        },
      })
    },
    [resetGrantAdministrator, resetRevokeAdministrator],
  )
  const userColumns = useMemo(
    () =>
      userColumn.columns([
        userColumn.accessor('display_name', {
          header: 'User',
          cell: ({ row }) => {
            const user = row.original

            return (
              <>
                <PrincipalName kind="user" detail={user.email}>
                  {user.display_name}
                </PrincipalName>
              </>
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
          cell: ({ row }) => {
            const user = row.original

            return (
              <GlobalAdminCell
                granted={globalAdministratorIDs.has(
                  principalKey('user', user.id),
                )}
                loading={administrators.isPending}
                unavailable={administrators.isError}
                onGrant={
                  user.status === 'deleting'
                    ? undefined
                    : () =>
                        requestGlobalAdminChange(
                          'grant',
                          'user',
                          user.id,
                          user.display_name,
                        )
                }
                onRevoke={
                  user.id === currentUserId
                    ? undefined
                    : () =>
                        requestGlobalAdminChange(
                          'revoke',
                          'user',
                          user.id,
                          user.display_name,
                        )
                }
              />
            )
          },
        }),
        userColumn.display({
          id: 'actions',
          cell: ({ row }) => {
            const user = row.original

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
                        setDeleteUser(user)
                      }
                }
                onEdit={() => {
                  setSelectedUser(user)
                  setUserForm('edit')
                }}
                onResetPassword={
                  user.id === currentUserId
                    ? undefined
                    : () => {
                        setSelectedUser(user)
                        setUserForm('reset')
                      }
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
                        setDisableUser(user)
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
      globalAdministratorIDs,
      administrators.isPending,
      administrators.isError,
      requestGlobalAdminChange,
      disable.isPending,
      enable.isPending,
      removeUser.isPending,
      resetRemoveUser,
      resetEnableUser,
      enableUser,
      resetDisableUser,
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
          cell: ({ row }) => {
            const group = row.original

            return <>{group.member_ids.length} directory users</>
          },
          meta: { cell: { variant: 'muted' } },
        }),
        groupColumn.display({
          id: 'global_admin',
          header: 'Global admin',
          cell: ({ row }) => {
            const group = row.original

            return (
              <GlobalAdminCell
                granted={globalAdministratorIDs.has(
                  principalKey('group', group.id),
                )}
                loading={administrators.isPending}
                unavailable={administrators.isError}
                onGrant={() =>
                  requestGlobalAdminChange(
                    'grant',
                    'group',
                    group.id,
                    group.name,
                  )
                }
                onRevoke={() =>
                  requestGlobalAdminChange(
                    'revoke',
                    'group',
                    group.id,
                    group.name,
                  )
                }
              />
            )
          },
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
    [
      globalAdministratorIDs,
      administrators.isPending,
      administrators.isError,
      requestGlobalAdminChange,
      resetRemoveGroup,
    ],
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
          cell: ({ row }) => {
            const account = row.original

            return (
              <GlobalAdminCell
                granted={globalAdministratorIDs.has(
                  principalKey('service_account', account.id),
                )}
                loading={administrators.isPending}
                unavailable={administrators.isError}
                onGrant={
                  account.status === 'deleting'
                    ? undefined
                    : () =>
                        requestGlobalAdminChange(
                          'grant',
                          'service_account',
                          account.id,
                          account.name,
                        )
                }
                onRevoke={() =>
                  requestGlobalAdminChange(
                    'revoke',
                    'service_account',
                    account.id,
                    account.name,
                  )
                }
              />
            )
          },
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
                  onClick={() => setTokensFor(account)}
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
      globalAdministratorIDs,
      administrators.isPending,
      administrators.isError,
      requestGlobalAdminChange,
      setAccountStatus.isPending,
      resetAccountStatus,
      changeAccountStatus,
      resetRemoveAccount,
    ],
  )
  const userTable = useTable({
    features: identityTableFeatures,
    columns: userColumns,
    data: users.data?.items ?? [],
    getRowId: (user) => user.id,
    manualPagination: true,
    rowCount: users.data?.total ?? 0,
    state: { pagination },
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, pagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
  })
  const groupTable = useTable({
    features: identityTableFeatures,
    columns: groupColumns,
    data: groups.data?.items ?? [],
    getRowId: (group) => group.id,
    manualPagination: true,
    rowCount: groups.data?.total ?? 0,
    state: { pagination },
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, pagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
  })
  const accountTable = useTable({
    features: identityTableFeatures,
    columns: accountColumns,
    data: accounts.data?.items ?? [],
    getRowId: (account) => account.id,
    manualPagination: true,
    rowCount: accounts.data?.total ?? 0,
    state: { pagination },
    onPaginationChange: (updater) => {
      const next = functionalUpdate(updater, pagination)
      onSearchChange({ page: next.pageIndex + 1, pageSize: next.pageSize })
    },
  })
  const activeTable =
    tab === 'users' ? userTable : tab === 'groups' ? groupTable : accountTable
  const lastPageIndex = Math.max(0, activeTable.getPageCount() - 1)
  useEffect(() => {
    if (
      active.isSuccess &&
      !active.isPlaceholderData &&
      pagination.pageIndex > lastPageIndex
    )
      onSearchChange({ page: lastPageIndex + 1 })
  }, [
    active.isSuccess,
    active.isPlaceholderData,
    pagination.pageIndex,
    lastPageIndex,
    onSearchChange,
  ])
  const renderDirectory = () => {
    if (!retainTokenWork && active.isError) {
      const error = active.error
      if (error instanceof ApiError && error.status === 403)
        return (
          <ForbiddenState
            title="Identity administration is restricted"
            description="Global administrator access is required to manage identities."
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
    const loadingDirectory = !retainTokenWork && active.isPending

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
                  if (tab === 'users') setUserForm('create')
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
                    ...(users.data && !users.isPlaceholderData
                      ? { count: users.data.total }
                      : {}),
                  },
                  {
                    id: 'groups',
                    label: 'Groups',
                    ...(groups.data && !groups.isPlaceholderData
                      ? { count: groups.data.total }
                      : {}),
                  },
                  {
                    id: 'service-accounts',
                    label: 'Service accounts',
                    ...(accounts.data && !accounts.isPlaceholderData
                      ? { count: accounts.data.total }
                      : {}),
                  },
                ]}
                value={tab}
                onChange={(value) => {
                  onSearchChange({ tab: value, page: 1 })
                }}
              />
            </div>
          }
          filters={[
            {
              id: 'identity-search',
              label: 'Search',
              type: 'text',
              value: search,
              placeholder: 'Name, email, description…',
              onValueChange: (value) => {
                onSearchChange({ q: value, page: 1 })
              },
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
                      onSearchChange({
                        status: value as typeof status,
                        page: 1,
                      })
                    },
                  },
                ]
              : []),
          ]}
          pagination={
            loadingDirectory
              ? undefined
              : {
                  summary:
                    items.length === 0
                      ? `No ${tab === 'service-accounts' ? 'service accounts' : tab}`
                      : `Showing ${offset + 1}–${Math.min(offset + items.length, total)} of ${total}`,
                  pageSize,
                  pageSizeId: 'identities-page-size',
                  onPageSizeChange: (value) => {
                    onSearchChange({ pageSize: value, page: 1 })
                  },
                  clearFiltersDisabled:
                    !search && status === 'all' && offset === 0,
                  onClearFilters: () => {
                    onSearchChange({ q: '', status: 'all', page: 1 })
                  },
                  canPrevious: activeTable.getCanPreviousPage(),
                  canNext: activeTable.getCanNextPage(),
                  onPrevious: () => activeTable.previousPage(),
                  onNext: () => activeTable.nextPage(),
                }
          }
        >
          <div
            id="identity-types-panel"
            role="tabpanel"
            aria-labelledby={`identity-types-${tab}-tab`}
            tabIndex={0}
          >
            {loadingDirectory ? (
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
  if (
    !retainTokenWork &&
    active.error instanceof ApiError &&
    active.error.status === 403
  )
    return directory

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
              ? `Grant global administration to ${globalAdminAction.target.principal_name}?`
              : `Revoke global administration from ${globalAdminAction.target.principal_name}?`
          }
          content={
            globalAdminAction.kind === 'grant'
              ? `This gives ${globalAdminAction.target.principal_name} organization-wide administration, including environment and identity management.`
              : `This removes organization-wide administration from ${globalAdminAction.target.principal_name} but leaves its environment grants intact.`
          }
          confirmLabel={
            globalAdminAction.kind === 'grant'
              ? 'Grant administrator'
              : 'Revoke administrator'
          }
          pending={globalAdminMutation.isPending}
          error={globalAdminMutation.error?.message}
          onConfirm={async () => {
            await globalAdminMutation.mutateAsync({
              principalKind: globalAdminAction.target.principal_kind,
              principalId: globalAdminAction.target.principal_id,
            })
            setGlobalAdminAction(null)
          }}
        />
      ) : null}
      {userForm && session.data ? (
        <UserFormSheet
          session={session.data}
          mode={userForm}
          user={selectedUser}
          onClose={() => {
            setUserForm(null)
            setSelectedUser(undefined)
          }}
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
      {tokensFor ? (
        <ServiceAccountTokensSheet
          account={tokensFor}
          onClose={() => setTokensFor(null)}
        />
      ) : null}
      <ConfirmDialog
        open={Boolean(disableUser)}
        onOpenChange={(open) => {
          if (!open && !disable.isPending) setDisableUser(null)
        }}
        title={`Disable ${disableUser?.display_name ?? 'user'}?`}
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
        title={`Delete ${deleteUser?.display_name ?? 'user'}?`}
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
        content="The group and its environment grants will be removed. Member users are untouched."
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
        content="The account, tokens, and environment grants will be removed."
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
