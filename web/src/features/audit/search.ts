import { parsePageSize } from '@/lib/routing/table-search'
import type { AuditActorKind, AuditStatus } from './api'

export type EnvironmentAuditSearch = {
  actor?: string
  actor_kind?: AuditActorKind
  action?: string
  parent?: string
  item_id?: string
  status?: AuditStatus
  q?: string
  pageSize?: number
}

const auditStatuses: readonly AuditStatus[] = ['started', 'succeeded', 'failed']

export function parseAuditSearch(
  search: Record<string, unknown>,
): EnvironmentAuditSearch {
  const rawPageSize =
    typeof search.pageSize === 'number' || typeof search.pageSize === 'string'
      ? Number(search.pageSize)
      : undefined
  const pageSize =
    rawPageSize === undefined ? undefined : parsePageSize(rawPageSize)
  const status =
    typeof search.status === 'string' &&
    auditStatuses.includes(search.status as AuditStatus)
      ? (search.status as AuditStatus)
      : undefined
  return {
    ...(typeof search.actor === 'string' && search.actor
      ? { actor: search.actor }
      : {}),
    ...(typeof search.actor_kind === 'string' &&
    ['user', 'service_account', 'system'].includes(search.actor_kind)
      ? { actor_kind: search.actor_kind as AuditActorKind }
      : {}),
    ...(typeof search.action === 'string' && search.action
      ? { action: search.action }
      : {}),
    ...(typeof search.parent === 'string' && search.parent
      ? { parent: search.parent }
      : {}),
    ...(typeof search.item_id === 'string' && search.item_id
      ? { item_id: search.item_id }
      : {}),
    ...(status ? { status } : {}),
    ...(typeof search.q === 'string' && search.q ? { q: search.q } : {}),
    ...(pageSize ? { pageSize } : {}),
  }
}
