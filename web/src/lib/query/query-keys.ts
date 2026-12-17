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
  servers: {
    inventories: (environmentId: string) =>
      ['environments', environmentId, 'servers', 'inventory'] as const,
    catalog: (environmentId: string) =>
      [...queryKeys.servers.inventories(environmentId), 'catalog'] as const,
    list: (environmentId: string, limit: number, offset: number) =>
      [
        ...queryKeys.servers.inventories(environmentId),
        { limit, offset },
      ] as const,
    detail: (environmentId: string, serverId: string) =>
      ['environments', environmentId, 'servers', serverId] as const,
    capabilities: (environmentId: string, serverId: string) =>
      [
        ...queryKeys.servers.detail(environmentId, serverId),
        'capabilities',
      ] as const,
  },
  zones: {
    settings: (environmentId: string, serverId: string, zoneId: string) =>
      [
        ...queryKeys.zones.detail(environmentId, serverId, zoneId),
        'settings',
      ] as const,
    all: (environmentId: string, serverId: string) =>
      ['environments', environmentId, 'servers', serverId, 'zones'] as const,
    detail: (environmentId: string, serverId: string, zoneId: string) =>
      [
        'environments',
        environmentId,
        'servers',
        serverId,
        'zones',
        zoneId,
      ] as const,
  },
  dnssec: {
    detail: (environmentId: string, serverId: string, zoneId: string) =>
      [
        'environments',
        environmentId,
        'servers',
        serverId,
        'zones',
        zoneId,
        'dnssec',
      ] as const,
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
    serverAll: (environmentId: string, serverId: string) =>
      [
        'environments',
        environmentId,
        'servers',
        serverId,
        'audit-events',
      ] as const,
    server: (
      environmentId: string,
      serverId: string,
      filters: Record<string, string | number | undefined>,
    ) =>
      [...queryKeys.audit.serverAll(environmentId, serverId), filters] as const,
  },
} as const
