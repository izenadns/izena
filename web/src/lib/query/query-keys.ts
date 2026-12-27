import type { ResourceParent } from '@/lib/api/openapi.gen'
import { parentKey } from '@/lib/resources'

export const queryKeys = {
  auth: {
    all: ['auth'] as const,
    session: ['auth', 'session'] as const,
    capabilities: (userId: string | undefined) =>
      ['auth', 'capabilities', userId] as const,
  },
  users: {
    all: ['users'] as const,
    personalTokens: (userId: string) =>
      ['users', userId, 'personal-tokens'] as const,
    list: (search: string, status: string, limit: number, offset: number) =>
      ['users', 'list', { search, status, limit, offset }] as const,
  },
  identities: {
    all: ['identities'] as const,
    groupMembers: (groupId: string) =>
      ['identities', 'group-members', groupId] as const,
    globalAdministrators: ['identities', 'global-administrators'] as const,
    groups: (search: string, limit: number, offset: number) =>
      ['identities', 'groups', { search, limit, offset }] as const,
    serviceAccounts: (search: string, limit: number, offset: number) =>
      ['identities', 'service-accounts', { search, limit, offset }] as const,
    serviceAccountTokens: (serviceAccountId: string) =>
      ['identities', 'service-account-tokens', serviceAccountId] as const,
  },
  environments: {
    all: ['environments'] as const,
    inventories: ['environments', 'inventory'] as const,
    catalog: ['environments', 'inventory', 'catalog'] as const,
    list: (search: string, limit: number, offset: number) =>
      [
        ...queryKeys.environments.inventories,
        { search, limit, offset },
      ] as const,
    detail: (environmentId: string) => ['environments', environmentId] as const,
    census: (environmentId: string) =>
      ['environments', environmentId, 'census'] as const,
    grants: (environmentId: string) =>
      ['environments', environmentId, 'grants'] as const,
  },
  parents: {
    catalog: (environmentId: string) =>
      ['environments', environmentId, 'parents', 'inventory'] as const,
    detail: (environmentId: string, parent: ResourceParent) =>
      ['environments', environmentId, 'parents', parentKey(parent)] as const,
  },
  items: {
    directory: (environmentId: string) =>
      ['environments', environmentId, 'items'] as const,
    all: (environmentId: string, parent: ResourceParent) =>
      [...queryKeys.parents.detail(environmentId, parent), 'items'] as const,
    detail: (environmentId: string, parent: ResourceParent, itemId: string) =>
      [...queryKeys.items.all(environmentId, parent), itemId] as const,
  },
  audit: {
    all: (environmentId: string) =>
      ['environments', environmentId, 'audit-events'] as const,
    environment: (
      environmentId: string,
      filters: Record<string, string | number | undefined>,
    ) => [...queryKeys.audit.all(environmentId), filters] as const,
    environmentTrail: (
      environmentId: string,
      filters: Record<string, string | number | undefined>,
    ) => [...queryKeys.audit.all(environmentId), 'trail', filters] as const,
    parentAll: (environmentId: string, parent: ResourceParent) =>
      [
        ...queryKeys.parents.detail(environmentId, parent),
        'audit-events',
      ] as const,
    parent: (
      environmentId: string,
      parent: ResourceParent,
      filters: Record<string, string | number | undefined>,
    ) =>
      [...queryKeys.audit.parentAll(environmentId, parent), filters] as const,
  },
} as const

// Identity searches share the grants prefix but are not grant lists.
export function isGrantListKey(key: readonly unknown[]) {
  if (typeof key[1] !== 'string') return false
  const list = queryKeys.environments.grants(key[1])
  return key.length === list.length && list.every((part, i) => part === key[i])
}
