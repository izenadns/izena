import * as api from '@/lib/api/openapi.gen'

export type AuditEvent = api.AuditEvent
export type AuditActorKind = NonNullable<
  api.ListAuditEventsParams['actor_kind']
>
export type AuditChoiceDimension =
  api.ListEnvironmentAuditFilterChoicesParams['dimension']
export type AuditChoice = api.AuditFilterChoice
export type AuditChoicePage = api.AuditFilterChoicePage

export type AuditStatus = NonNullable<api.ListAuditEventsParams['status']>

export interface AuditFilters {
  actor?: string
  actorKind?: AuditActorKind
  serverId?: string
  action?: string
  zoneId?: string
  status?: AuditStatus
  limit?: number
  query?: string
}

export function auditQueryParams(
  filters: AuditFilters,
  cursor?: string,
  includeServerId = false,
) {
  return {
    limit: filters.limit ?? 20,
    ...(cursor ? { cursor } : {}),
    ...(filters.actor ? { actor: filters.actor } : {}),
    ...(filters.actorKind ? { actor_kind: filters.actorKind } : {}),
    ...(includeServerId && filters.serverId
      ? { server_id: filters.serverId }
      : {}),
    ...(filters.action ? { action: filters.action } : {}),
    ...(filters.zoneId ? { zone_id: filters.zoneId } : {}),
    ...(filters.status ? { status: filters.status } : {}),
    ...(filters.query ? { q: filters.query } : {}),
  }
}

export function auditChoiceQueryParams(filters: AuditFilters, cursor?: string) {
  return { ...auditQueryParams(filters, cursor, true), limit: 100 }
}

export async function listAuditFilterChoices(
  environmentId: string,
  dimension: AuditChoiceDimension,
  filters: AuditFilters,
  cursor: string | undefined,
  signal: AbortSignal,
): Promise<AuditChoicePage> {
  const query = {
    ...auditChoiceQueryParams(filters, cursor),
    dimension,
  }
  return api.listEnvironmentAuditFilterChoices(environmentId, query, { signal })
}
