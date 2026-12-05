import * as generated from '@/lib/api/openapi.gen'
import { invalidateAuthorizationQueries } from '@/features/access/queries'
import { invalidateAuditQueries } from '@/features/audit/queries'
import { queryKeys } from '@/lib/query/query-keys'
import {
  keepPreviousData,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import {
  setGlobalServiceAccountStatus,
  setGlobalServiceAccountTokenStatus,
  setPersonalTokenStatus,
  type IdentityListOptions,
} from './api'

export {
  useCreateGroup,
  useReplaceGroupMembers,
  useUpdateGroup,
} from '@/lib/api/openapi.gen'

export function useGroups({
  search = '',
  limit = 20,
  offset = 0,
}: IdentityListOptions = {}) {
  return generated.useListGroups(
    { search, limit, offset },
    {
      query: {
        queryKey: queryKeys.identities.groups(search, limit, offset),
        staleTime: 15_000,
        placeholderData: keepPreviousData,
      },
    },
  )
}

export function useDirectoryGroupMembers(groupId?: string) {
  return generated.useListGroupMembers(groupId ?? '', {
    query: { enabled: Boolean(groupId) },
  })
}

export function useIdentityServiceAccounts({
  search = '',
  limit = 20,
  offset = 0,
}: IdentityListOptions = {}) {
  return generated.useListGlobalServiceAccounts(
    { search, limit, offset },
    {
      query: {
        queryKey: queryKeys.identities.serviceAccounts(search, limit, offset),
        staleTime: 15_000,
        placeholderData: keepPreviousData,
      },
    },
  )
}

export function useGlobalAdministrators() {
  return generated.useListGlobalAdministrators({
    query: {
      queryKey: queryKeys.identities.globalAdministrators,
      staleTime: 15_000,
    },
  })
}

export function useDeleteGroup() {
  const client = useQueryClient()
  return generated.useDeleteGroup({
    mutation: { onSettled: () => invalidateAuthorizationQueries(client) },
  })
}

export function useGrantGlobalAdministrator() {
  const client = useQueryClient()
  return generated.useGrantGlobalAdministrator({
    mutation: { onSettled: () => invalidateAuthorizationQueries(client) },
  })
}

export function useRevokeGlobalAdministrator() {
  const client = useQueryClient()
  return generated.useRevokeGlobalAdministrator({
    mutation: { onSettled: () => invalidateAuthorizationQueries(client) },
  })
}

export function useCreateIdentityServiceAccount() {
  const client = useQueryClient()
  return generated.useCreateGlobalServiceAccount({
    mutation: { onSettled: () => invalidateAuthorizationQueries(client) },
  })
}

export function useUpdateIdentityServiceAccount() {
  const client = useQueryClient()
  return generated.useUpdateGlobalServiceAccount({
    mutation: { onSettled: () => invalidateAuthorizationQueries(client) },
  })
}

export function useDeleteIdentityServiceAccount() {
  const client = useQueryClient()
  return generated.useDeleteGlobalServiceAccount({
    mutation: { onSettled: () => invalidateAuthorizationQueries(client) },
  })
}

export function useSetIdentityServiceAccountStatus() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      setGlobalServiceAccountStatus(id, enabled),
    onSettled: () => invalidateAuthorizationQueries(client),
  })
}

export function useGlobalServiceAccountTokens(serviceAccountId: string) {
  return useQuery(
    generated.getListGlobalServiceAccountTokensQueryOptions(serviceAccountId, {
      query: {
        queryKey: queryKeys.identities.serviceAccountTokens(serviceAccountId),
        enabled: Boolean(serviceAccountId),
        staleTime: 15_000,
      },
    }),
  )
}

function invalidateServiceAccountTokens(
  client: ReturnType<typeof useQueryClient>,
  serviceAccountId: string,
) {
  return Promise.all([
    client.invalidateQueries({
      queryKey: queryKeys.identities.serviceAccountTokens(serviceAccountId),
    }),
    invalidateAuditQueries(client),
  ]).then(() => undefined)
}

export function useCreateGlobalServiceAccountToken(serviceAccountId: string) {
  const client = useQueryClient()
  return generated.useCreateGlobalServiceAccountToken({
    mutation: {
      scope: { id: `issue-service-account-token:${serviceAccountId}` },
      retry: false,
      gcTime: 0,
      onSettled: (_value, _error, variables) =>
        invalidateServiceAccountTokens(client, variables.serviceAccountId),
    },
  })
}

export function useSetGlobalServiceAccountTokenStatus() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({
      serviceAccountId,
      tokenId,
      enabled,
    }: {
      serviceAccountId: string
      tokenId: string
      enabled: boolean
    }) =>
      setGlobalServiceAccountTokenStatus(serviceAccountId, tokenId, enabled),
    onSettled: (_value, _error, variables) =>
      invalidateServiceAccountTokens(client, variables.serviceAccountId),
  })
}

export function useDeleteGlobalServiceAccountToken() {
  const client = useQueryClient()
  return generated.useDeleteGlobalServiceAccountToken({
    mutation: {
      onSettled: (_value, _error, variables) =>
        invalidateServiceAccountTokens(client, variables.serviceAccountId),
    },
  })
}

export function usePersonalTokens(userId: string) {
  return generated.useListPersonalTokens({
    query: {
      queryKey: queryKeys.users.personalTokens(userId),
      enabled: Boolean(userId),
      staleTime: 15_000,
    },
  })
}

function invalidatePersonalTokens(
  client: ReturnType<typeof useQueryClient>,
  userId: string,
) {
  return Promise.all([
    client.invalidateQueries({
      queryKey: queryKeys.users.personalTokens(userId),
    }),
    invalidateAuditQueries(client),
  ]).then(() => undefined)
}

export function useIssuePersonalToken(userId: string) {
  const client = useQueryClient()
  return generated.useCreatePersonalToken({
    mutation: {
      scope: { id: `personal-credentials:${userId}` },
      retry: false,
      gcTime: 0,
      onSettled: () => invalidatePersonalTokens(client, userId),
    },
  })
}

export function useSetPersonalTokenStatus(userId: string) {
  const client = useQueryClient()
  return useMutation({
    scope: { id: `personal-credentials:${userId}` },
    retry: false,
    mutationFn: ({ tokenId, enabled }: { tokenId: string; enabled: boolean }) =>
      setPersonalTokenStatus(tokenId, enabled),
    onSettled: () => invalidatePersonalTokens(client, userId),
  })
}

export function useDeletePersonalToken(userId: string) {
  const client = useQueryClient()
  return generated.useDeletePersonalToken({
    mutation: {
      scope: { id: `personal-credentials:${userId}` },
      retry: false,
      onSettled: () => invalidatePersonalTokens(client, userId),
    },
  })
}

export function useReplacePersonalTokenGrants(userId: string) {
  const client = useQueryClient()
  return generated.useReplacePersonalTokenGrants({
    mutation: {
      scope: { id: `personal-credentials:${userId}` },
      retry: false,
      onSettled: () => invalidatePersonalTokens(client, userId),
    },
  })
}
