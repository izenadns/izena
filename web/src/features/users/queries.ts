import * as generated from '@/lib/api/openapi.gen'
import { invalidateAuthorizationQueries } from '@/features/access/queries'
import { collectPaginatedItems } from '@/lib/api/pagination'
import { queryKeys } from '@/lib/query/query-keys'
import {
  keepPreviousData,
  queryOptions,
  useMutation,
  useQueryClient,
} from '@tanstack/react-query'
import { disableUser, enableUser, type ListUsersOptions } from './api'

export function useUsers({
  search = '',
  status,
  limit = 50,
  offset = 0,
}: ListUsersOptions = {}) {
  return generated.useListUsers(
    { search, ...(status ? { status } : {}), limit, offset },
    {
      query: {
        queryKey: queryKeys.users.list(search, status ?? '', limit, offset),
        staleTime: 15_000,
        placeholderData: keepPreviousData,
      },
    },
  )
}

export const userCatalogQueryOptions = () =>
  queryOptions({
    queryKey: [...queryKeys.users.all, 'catalog'],
    queryFn: async ({ signal }) => ({
      items: await collectPaginatedItems(
        (page) => generated.listUsers({ search: '', ...page }, { signal }),
        signal,
      ),
    }),
    staleTime: 15_000,
  })

export function useCreateUser() {
  const queryClient = useQueryClient()
  return generated.useCreateUser({
    mutation: {
      gcTime: 0,
      onSettled: () => invalidateAuthorizationQueries(queryClient),
    },
  })
}

export function useUpdateUser() {
  const queryClient = useQueryClient()
  return generated.useUpdateUser({
    mutation: { onSettled: () => invalidateAuthorizationQueries(queryClient) },
  })
}

export function useResetUserPassword() {
  const queryClient = useQueryClient()
  return generated.useResetUserPassword({
    mutation: {
      gcTime: 0,
      onSettled: () => invalidateAuthorizationQueries(queryClient),
    },
  })
}

function useUserStatusMutation(action: 'disable' | 'enable') {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (userId: string) =>
      (action === 'disable' ? disableUser : enableUser)(userId),
    onSettled: () => invalidateAuthorizationQueries(queryClient),
  })
}

export function useDisableUser() {
  return useUserStatusMutation('disable')
}

export function useEnableUser() {
  return useUserStatusMutation('enable')
}

export function useDeleteUser() {
  const queryClient = useQueryClient()
  return generated.useDeleteUser({
    mutation: { onSettled: () => invalidateAuthorizationQueries(queryClient) },
  })
}
