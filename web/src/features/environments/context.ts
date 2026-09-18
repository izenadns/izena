import type * as api from '@/lib/api/openapi.gen'

export type EnvironmentSummary = Pick<api.Environment, 'id' | 'name' | 'role'>

const rememberedEnvironmentKey = 'izena.selected-environment'

/** Scoped-only access has a DNS workspace, not an environment-wide overview. */
export function environmentEntryRoute(
  environment: Pick<EnvironmentSummary, 'role'>,
) {
  return environment.role
    ? '/environments/$environmentId'
    : '/environments/$environmentId/zones'
}

/**
 * Resolve navigation preference against the server-provided choices. The
 * result is only a route preference; every environment API request is authorized
 * independently by the server.
 */
export function resolveEnvironmentSelection(
  environments: readonly EnvironmentSummary[],
  requestedId?: string | null,
  rememberedId?: string | null,
): string | null {
  const candidates = [requestedId, rememberedId]
  for (const candidate of candidates) {
    if (
      candidate &&
      environments.some((environment) => environment.id === candidate)
    ) {
      return candidate
    }
  }
  return environments[0]?.id ?? null
}

export function rememberEnvironmentSelection(
  environmentId: string,
  storage?: Pick<Storage, 'setItem'>,
): void {
  try {
    const storageProvider =
      storage ??
      (typeof window === 'undefined' ? undefined : window.localStorage)
    storageProvider?.setItem(rememberedEnvironmentKey, environmentId)
  } catch {
    // Storage is an optional preference; navigation works when it is disabled.
  }
}

export function readRememberedEnvironment(
  storage?: Pick<Storage, 'getItem'>,
): string | null {
  try {
    const storageProvider =
      storage ??
      (typeof window === 'undefined' ? undefined : window.localStorage)
    return storageProvider?.getItem(rememberedEnvironmentKey) ?? null
  } catch {
    return null
  }
}
