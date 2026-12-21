import * as generated from '@/lib/api/openapi.gen'
import { useAuthorizationMutationOptions } from '@/features/access/queries'
import { collectPaginatedItems } from '@/lib/api/pagination'
import { queryKeys } from '@/lib/query/query-keys'
import { queryOptions, useMutation } from '@tanstack/react-query'
import { disableUser, enableUser, type ListUsersOptions } from './api'

export function useUsers(
  { search = '', status, limit = 50, offset = 0 }: ListUsersOptions,
  enabled: boolean,
) {
  return generated.useListUsers(
    { search, ...(status ? { status } : {}), limit, offset },
    {
      query: {
        enabled,
        queryKey: queryKeys.users.list(search, status ?? '', limit, offset),
        meta: { identityDirectory: true },
        staleTime: 15_000,
      },
    },
  )
}

export const userCatalogQueryOptions = () =>
  queryOptions({
    queryKey: [...queryKeys.users.all, 'catalog'],
    meta: { identityDirectory: true },
    queryFn: async ({ signal }) => ({
      items: await collectPaginatedItems(
        (page) => generated.listUsers({ search: '', ...page }, { signal }),
        signal,
      ),
    }),
    staleTime: 15_000,
  })

export function useCreateUser() {
  return generated.useCreateUser({
    mutation: { ...useAuthorizationMutationOptions(), gcTime: 0 },
  })
}

export function useUpdateUser() {
  return generated.useUpdateUser({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useResetUserPassword() {
  return generated.useResetUserPassword({
    mutation: { ...useAuthorizationMutationOptions(), gcTime: 0 },
  })
}

function useUserStatusMutation(action: 'disable' | 'enable') {
  return useMutation({
    mutationFn: (userId: string) =>
      (action === 'disable' ? disableUser : enableUser)(userId),
    ...useAuthorizationMutationOptions(),
  })
}

export function useDisableUser() {
  return useUserStatusMutation('disable')
}

export function useEnableUser() {
  return useUserStatusMutation('enable')
}

export function useDeleteUser() {
  return generated.useDeleteUser({
    mutation: useAuthorizationMutationOptions(),
  })
}
