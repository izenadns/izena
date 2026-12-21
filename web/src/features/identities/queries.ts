import { useEffect } from 'react'
import { useSystemAccess } from '@/features/auth/queries'
import { isUnauthorized } from '@/lib/api/errors'
import * as generated from '@/lib/api/openapi.gen'
import { useAuthorizationMutationOptions } from '@/features/access/queries'
import { invalidateAuditQueries } from '@/features/audit/queries'
import { queryKeys } from '@/lib/query/query-keys'
import {
  type QueryKey,
  useMutation,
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

// The navigation observer stays mounted even after leaving the directory.
export function useIdentityNavigation(enabled: boolean) {
  const client = useQueryClient()
  const { capability, denied, isSystemAdmin } = useSystemAccess({
    enabled,
    poll: true,
  })
  useEffect(() => {
    if (!denied) return
    client.removeQueries({
      predicate: (query) => query.meta?.identityDirectory === true,
    })
    if (isUnauthorized(capability.error))
      void client.invalidateQueries({ queryKey: queryKeys.auth.session })
  }, [client, denied, capability.error])
  return isSystemAdmin
}

export function useGroups(
  { search = '', limit = 20, offset = 0 }: IdentityListOptions,
  enabled: boolean,
) {
  return generated.useListGroups(
    { search, limit, offset },
    {
      query: {
        enabled,
        queryKey: queryKeys.identities.groups(search, limit, offset),
        meta: { identityDirectory: true },
        staleTime: 15_000,
      },
    },
  )
}

export function useDirectoryGroupMembers(groupId?: string) {
  return generated.useListGroupMembers(groupId ?? '', {
    query: {
      enabled: Boolean(groupId),
      queryKey: queryKeys.identities.groupMembers(groupId ?? ''),
      meta: { identityDirectory: true },
    },
  })
}

export function useIdentityServiceAccounts(
  { search, limit, offset }: Required<IdentityListOptions>,
  enabled: boolean,
) {
  return generated.useListGlobalServiceAccounts(
    { search, limit, offset },
    {
      query: {
        enabled,
        queryKey: queryKeys.identities.serviceAccounts(search, limit, offset),
        meta: { identityDirectory: true },
        staleTime: 15_000,
      },
    },
  )
}

export function useGlobalAdministrators() {
  return generated.useListGlobalAdministrators({
    query: {
      queryKey: queryKeys.identities.globalAdministrators,
      meta: { identityDirectory: true },
      staleTime: 15_000,
    },
  })
}

export function useDeleteGroup() {
  return generated.useDeleteGroup({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useGrantGlobalAdministrator() {
  return generated.useGrantGlobalAdministrator({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useRevokeGlobalAdministrator() {
  return generated.useRevokeGlobalAdministrator({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useCreateIdentityServiceAccount() {
  return generated.useCreateGlobalServiceAccount({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useUpdateIdentityServiceAccount() {
  return generated.useUpdateGlobalServiceAccount({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useDeleteIdentityServiceAccount() {
  return generated.useDeleteGlobalServiceAccount({
    mutation: useAuthorizationMutationOptions(),
  })
}

export function useSetIdentityServiceAccountStatus() {
  return useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      setGlobalServiceAccountStatus(id, enabled),
    ...useAuthorizationMutationOptions(),
  })
}

export function useGlobalServiceAccountTokens(
  serviceAccountId: string,
  enabled: boolean,
) {
  return generated.useListGlobalServiceAccountTokens(serviceAccountId, {
    query: {
      meta: { identityDirectory: true },
      queryKey: queryKeys.identities.serviceAccountTokens(serviceAccountId),
      enabled: enabled && Boolean(serviceAccountId),
      staleTime: 15_000,
    },
  })
}

async function invalidateTokens(
  client: ReturnType<typeof useQueryClient>,
  queryKey: QueryKey,
) {
  await Promise.all([
    client.invalidateQueries({ queryKey }),
    invalidateAuditQueries(client),
  ])
}

// Do not hold a one-time receipt open while the list and audit refresh.
// Only a status change returns a token suitable for the list cache.
function applyTokenStatus<T extends { id: string }>(
  client: ReturnType<typeof useQueryClient>,
  queryKey: QueryKey,
  token: T | undefined,
) {
  if (token) {
    client.setQueryData<T[]>(queryKey, (tokens) =>
      tokens?.map((row) => (row.id === token.id ? token : row)),
    )
  }
  void invalidateTokens(client, queryKey)
}

export function useCreateGlobalServiceAccountToken(serviceAccountId: string) {
  const client = useQueryClient()
  return generated.useCreateGlobalServiceAccountToken({
    mutation: {
      scope: { id: `issue-service-account-token:${serviceAccountId}` },
      retry: false,
      gcTime: 0,
      onSettled: (_value, error, variables) => {
        const refresh = invalidateTokens(
          client,
          queryKeys.identities.serviceAccountTokens(variables.serviceAccountId),
        )
        return error ? refresh : undefined
      },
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
    onSettled: (token, _error, variables) =>
      applyTokenStatus(
        client,
        queryKeys.identities.serviceAccountTokens(variables.serviceAccountId),
        token,
      ),
  })
}

export function useDeleteGlobalServiceAccountToken() {
  const client = useQueryClient()
  return generated.useDeleteGlobalServiceAccountToken({
    mutation: {
      onSettled: (_value, _error, variables) =>
        void invalidateTokens(
          client,
          queryKeys.identities.serviceAccountTokens(variables.serviceAccountId),
        ),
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

export function useIssuePersonalToken(userId: string) {
  const client = useQueryClient()
  return generated.useCreatePersonalToken({
    mutation: {
      scope: { id: `personal-credentials:${userId}` },
      retry: false,
      gcTime: 0,
      onSettled: (_value, error) => {
        const refresh = invalidateTokens(
          client,
          queryKeys.users.personalTokens(userId),
        )
        return error ? refresh : undefined
      },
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
    onSettled: (token) =>
      applyTokenStatus(client, queryKeys.users.personalTokens(userId), token),
  })
}

export function useDeletePersonalToken(userId: string) {
  const client = useQueryClient()
  return generated.useDeletePersonalToken({
    mutation: {
      scope: { id: `personal-credentials:${userId}` },
      retry: false,
      onSettled: () =>
        invalidateTokens(client, queryKeys.users.personalTokens(userId)),
    },
  })
}

export function useReplacePersonalTokenGrants(userId: string) {
  const client = useQueryClient()
  return generated.useReplacePersonalTokenGrants({
    mutation: {
      scope: { id: `personal-credentials:${userId}` },
      retry: false,
      onSettled: () =>
        invalidateTokens(client, queryKeys.users.personalTokens(userId)),
    },
  })
}
